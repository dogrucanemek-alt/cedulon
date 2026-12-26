package runner

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

var v3Dir = filepath.Join("..", "..", "..", "interop", "pq", "v3")

func makeV3DecisionWithPair(t *testing.T, keys *v3Keys, pairRaw []byte) (jsVal, []*pinPair) {
	t.Helper()
	l, err := buildV3Ledger(keys)
	if err != nil {
		t.Fatal(err)
	}
	issuer := keys.byName["issuer"]
	payload := decisionCbor(l.tClaims)
	pq, err := signPQCustomPair(issuer.mlPriv, issuer.mlSPKI, payload, ctyDecisionRecord, pairRaw)
	if err != nil {
		t.Fatal(err)
	}
	doc := copyMap(l.t)
	doc["pqCoseHex"] = hex.EncodeToString(pq)
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	v, err := parsePresented(raw)
	if err != nil {
		t.Fatal(err)
	}
	return v, []*pinPair{{name: "issuer", edSPKI: issuer.edSPKI, edRaw: issuer.edPub, mlSPKI: issuer.mlSPKI, mlKey: issuer.mlPriv.PublicKey()}}
}

func makeV3CheckpointWithPair(t *testing.T, keys *v3Keys, pairRaw []byte) (jsVal, []*pinPair) {
	t.Helper()
	l, err := buildV3Ledger(keys)
	if err != nil {
		t.Fatal(err)
	}
	issuer := keys.byName["issuer"]
	payload := checkpointCborSha512(l.kTClaims)
	classicHex := l.kT["checkpoint"].(map[string]any)["coseHex"].(string)
	classic, err := hex.DecodeString(classicHex)
	if err != nil {
		t.Fatal(err)
	}
	_ = classic
	pq, err := signPQCustomPair(issuer.mlPriv, issuer.mlSPKI, payload, ctyCheckpoint, pairRaw)
	if err != nil {
		t.Fatal(err)
	}
	doc := copyMap(l.kT)
	doc["pqCoseHex"] = hex.EncodeToString(pq)
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	v, err := parsePresented(raw)
	if err != nil {
		t.Fatal(err)
	}
	return v, []*pinPair{{name: "issuer", edSPKI: issuer.edSPKI, edRaw: issuer.edPub, mlSPKI: issuer.mlSPKI, mlKey: issuer.mlPriv.PublicKey()}}
}

func TestV3PairTableBothKinds(t *testing.T) {
	keys, err := deriveV3Keys()
	if err != nil {
		t.Fatal(err)
	}
	l, err := buildV3Ledger(keys)
	if err != nil {
		t.Fatal(err)
	}
	issuer := keys.byName["issuer"]

	ktClassicHex := l.kT["checkpoint"].(map[string]any)["coseHex"].(string)
	ktClassic, err := hex.DecodeString(ktClassicHex)
	if err != nil {
		t.Fatal(err)
	}

	buildCases := func(classic []byte) []struct {
		name   string
		pair   []byte
		code   string
		detail string
	} {
		d32 := sha256Sum(classic)
		d48 := sha384(classic)
		d48Wrong := append([]byte(nil), d48...)
		d48Wrong[0] ^= 0x01
		d64 := sha512Sum(classic)
		d64Wrong := append([]byte(nil), d64...)
		d64Wrong[0] ^= 0x01
		algs := encodeArray([][]byte{encodeInt(algEd25519), encodeInt(algMLDSA87)})
		swapped := encodeArray([][]byte{encodeInt(algMLDSA87), encodeInt(algEd25519)})
		return []struct {
			name   string
			pair   []byte
			code   string
			detail string
		}{
			{"v1 32B", encodeArray([][]byte{encodeInt(1), algs, encodeBstr(d32)}), "pq-suite-mismatch", "pair-value"},
			{"v1 48B right", encodeArray([][]byte{encodeInt(1), algs, encodeBstr(d48)}), "pq-suite-mismatch", "pair-version"},
			{"v1 48B wrong", encodeArray([][]byte{encodeInt(1), algs, encodeBstr(d48Wrong)}), "pq-suite-mismatch", "pair-version"},
			{"v1 64B", encodeArray([][]byte{encodeInt(1), algs, encodeBstr(d64)}), "pq-suite-mismatch", "pair-value"},
			{"v2 32B", encodeArray([][]byte{encodeInt(2), algs, encodeBstr(d32)}), "pq-suite-mismatch", "pair-value"},
			{"v2 48B", encodeArray([][]byte{encodeInt(2), algs, encodeBstr(d48)}), "pq-suite-mismatch", "pair-value"},
			{"v2 64B wrong", encodeArray([][]byte{encodeInt(2), algs, encodeBstr(d64Wrong)}), "pq-suite-mismatch", "pair-digest"},
			{"v2 64B right", encodeArray([][]byte{encodeInt(2), algs, encodeBstr(d64)}), "", ""},
			{"v2 swapped algs", encodeArray([][]byte{encodeInt(2), swapped, encodeBstr(d64)}), "pq-suite-mismatch", "pair-value"},
			{"v2 fourth member", encodeArray([][]byte{encodeInt(2), algs, encodeBstr(d64), encodeInt(0)}), "pq-suite-mismatch", "pair-value"},
			{"v3 64B", encodeArray([][]byte{encodeInt(3), algs, encodeBstr(d64)}), "pq-suite-mismatch", "pair-value"},
			{"v2 digest text", encodeArray([][]byte{encodeInt(2), algs, encodeText("not-bstr")}), "pq-suite-mismatch", "pair-value"},
		}
	}

	for _, tc := range buildCases(l.tBytes) {
		v, policy := makeV3DecisionWithPair(t, keys, tc.pair)
		ref := verifyHybridDecisionSha512Vector(v, true, policy, ctyDecisionRecord)
		if tc.code == "" {
			if ref != nil {
				t.Errorf("decision-record-sha512 %s: got %s/%s, want accepted", tc.name, ref.code, ref.detail)
			}
		} else {
			if ref == nil || ref.code != tc.code || ref.detail != tc.detail {
				t.Errorf("decision-record-sha512 %s: got %v, want %s/%s", tc.name, ref, tc.code, tc.detail)
			}
		}
	}

	for _, tc := range buildCases(ktClassic) {
		v, policy := makeV3CheckpointWithPair(t, keys, tc.pair)
		ref := verifyHybridCheckpointSha512Vector(v, true, policy, ctyCheckpoint)
		if tc.code == "" {
			if ref != nil {
				t.Errorf("checkpoint-sha512 %s: got %s/%s, want accepted", tc.name, ref.code, ref.detail)
			}
		} else {
			if ref == nil || ref.code != tc.code || ref.detail != tc.detail {
				t.Errorf("checkpoint-sha512 %s: got %v, want %s/%s", tc.name, ref, tc.code, tc.detail)
			}
		}
	}

	// No pair label at all -> pair-missing (at the protected header label layer).
	for _, kind := range []struct {
		name    string
		cty     string
		payload []byte
		base    map[string]any
		verify  func(jsVal, []*pinPair) *refusal
	}{
		{"decision-record-sha512", ctyDecisionRecord, decisionCbor(l.tClaims), l.t, func(v jsVal, p []*pinPair) *refusal {
			return verifyHybridDecisionSha512Vector(v, true, p, ctyDecisionRecord)
		}},
		{"checkpoint-sha512", ctyCheckpoint, checkpointCborSha512(l.kTClaims), l.kT, func(v jsVal, p []*pinPair) *refusal {
			return verifyHybridCheckpointSha512Vector(v, true, p, ctyCheckpoint)
		}},
	} {
		headerNoPair := protectedHeader(algMLDSA87, kidOf(issuer.mlSPKI), kind.cty, nil)
		sig, err := signMLDSA(issuer.mlPriv, sigStructure(headerNoPair, kind.payload), "")
		if err != nil {
			t.Fatal(err)
		}
		pqNoPair := encodeSign1(headerNoPair, kind.payload, sig)
		doc := copyMap(kind.base)
		doc["pqCoseHex"] = hex.EncodeToString(pqNoPair)
		raw, _ := json.Marshal(doc)
		v, _ := parsePresented(raw)
		policy := []*pinPair{{name: "issuer", edSPKI: issuer.edSPKI, edRaw: issuer.edPub, mlSPKI: issuer.mlSPKI, mlKey: issuer.mlPriv.PublicKey()}}
		ref := kind.verify(v, policy)
		if ref == nil || ref.code != "pq-suite-mismatch" || ref.detail != "pair-missing" {
			t.Errorf("%s no pair label: got %v, want pq-suite-mismatch/pair-missing", kind.name, ref)
		}
	}

	// Integer written in a longer form (0x18 0x02 for version 2) -> cbor-non-deterministic at COSE decode layer.
	for _, kind := range []struct {
		name    string
		cty     string
		payload []byte
		classic []byte
		base    map[string]any
		verify  func(jsVal, []*pinPair) *refusal
	}{
		{"decision-record-sha512", ctyDecisionRecord, decisionCbor(l.tClaims), l.tBytes, l.t, func(v jsVal, p []*pinPair) *refusal {
			return verifyHybridDecisionSha512Vector(v, true, p, ctyDecisionRecord)
		}},
		{"checkpoint-sha512", ctyCheckpoint, checkpointCborSha512(l.kTClaims), ktClassic, l.kT, func(v jsVal, p []*pinPair) *refusal {
			return verifyHybridCheckpointSha512Vector(v, true, p, ctyCheckpoint)
		}},
	} {
		nonCanonPair := encodeArray([][]byte{
			{0x18, 0x02},
			encodeArray([][]byte{encodeInt(algEd25519), encodeInt(algMLDSA87)}),
			encodeBstr(sha512Sum(kind.classic)),
		})
		header := protectedHeader(algMLDSA87, kidOf(issuer.mlSPKI), kind.cty, nonCanonPair)
		sig, err := signMLDSA(issuer.mlPriv, sigStructure(header, kind.payload), "")
		if err != nil {
			t.Fatal(err)
		}
		pq := encodeSign1(header, kind.payload, sig)
		doc := copyMap(kind.base)
		doc["pqCoseHex"] = hex.EncodeToString(pq)
		raw, _ := json.Marshal(doc)
		v, _ := parsePresented(raw)
		policy := []*pinPair{{name: "issuer", edSPKI: issuer.edSPKI, edRaw: issuer.edPub, mlSPKI: issuer.mlSPKI, mlKey: issuer.mlPriv.PublicKey()}}
		ref := kind.verify(v, policy)
		if ref == nil || ref.code != "pq-signature-bad" || ref.detail != "cbor-non-deterministic" {
			t.Errorf("%s non-canonical pair int: got %v, want pq-signature-bad/cbor-non-deterministic", kind.name, ref)
		}
	}

	// Version 2 pair on a v1/v2 record (pairMatches) must be refused.
	v2Keys, err := deriveV2Keys()
	if err != nil {
		t.Fatal(err)
	}
	decider := v2Keys.byName["decider"]
	v2Payload, v2Claims := v2Decision(thumbOf(decider))
	v2Classic, err := signClassic(decider.edPriv, decider.edSPKI, v2Payload, ctyDecisionRecord)
	if err != nil {
		t.Fatal(err)
	}
	v2PairV2PQ, err := signPQVersion2(decider.mlPriv, decider.mlSPKI, v2Payload, v2Classic, ctyDecisionRecord)
	if err != nil {
		t.Fatal(err)
	}
	v2RecObj, err := decisionForm(v2Claims, v2Classic, decider)
	if err != nil {
		t.Fatal(err)
	}
	v2WrapperRaw, _ := json.Marshal(map[string]any{"hybrid": 1, "receipt": v2RecObj, "pqCoseHex": hex.EncodeToString(v2PairV2PQ)})
	v2Val, _ := parsePresented(v2WrapperRaw)
	v2Policy := []*pinPair{{name: "decider", edSPKI: decider.edSPKI, edRaw: decider.edPub, mlSPKI: decider.mlSPKI, mlKey: decider.mlPriv.PublicKey()}}
	if ref := verifyHybridDecisionVector(v2Val, true, v2Policy, ctyDecisionRecord); ref == nil || ref.code != "pq-suite-mismatch" || ref.detail != "pair-digest" {
		t.Errorf("v2 decision-record with pair v2: got %v, want pq-suite-mismatch/pair-digest", ref)
	}
	if err := verifyHybrid(v2Classic, v2PairV2PQ, decider.edPub, decider.mlPriv.PublicKey(), "decision-record"); err == nil || err.Error() != "pair-digest" {
		t.Errorf("verifyHybrid with pair v2: got %v, want pair-digest", err)
	}
}

func TestV3Hex128Grammar(t *testing.T) {
	good := strings.Repeat("0123456789abcdef", 8)
	if !isSha512Hex(good) {
		t.Fatalf("valid 128-hex rejected")
	}
	bad := []struct {
		name string
		val  string
	}{
		{"64 digits", strings.Repeat("a", 64)},
		{"127 digits", strings.Repeat("a", 127)},
		{"129 digits", strings.Repeat("a", 129)},
		{"upper case", "A" + strings.Repeat("a", 127)},
		{"trailing LF", good + "\n"},
		{"leading space", " " + good[:127]},
		{"non-hex", "g" + strings.Repeat("a", 127)},
	}
	for _, tc := range bad {
		if isSha512Hex(tc.val) {
			t.Errorf("isSha512Hex(%s) = true, want false", tc.name)
		}
	}

	// Verify through both decision-record-sha512 and checkpoint-sha512.
	keys, err := deriveV3Keys()
	if err != nil {
		t.Fatal(err)
	}
	l, err := buildV3Ledger(keys)
	if err != nil {
		t.Fatal(err)
	}
	issuer := keys.byName["issuer"]
	policy := []*pinPair{{name: "issuer", edSPKI: issuer.edSPKI, edRaw: issuer.edPub, mlSPKI: issuer.mlSPKI, mlKey: issuer.mlPriv.PublicKey()}}

	for _, tc := range bad {
		claims := copyMap(l.tClaims)
		claims["prevRecordHash"] = tc.val
		rec, _, err := signHybridDecisionV3(claims, issuer)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(rec)
		v, _ := parsePresented(raw)
		ref := verifyHybridDecisionSha512Vector(v, true, policy, ctyDecisionRecord)
		if ref == nil || ref.code != "pq-suite-mismatch" || ref.detail != "malformed-prev-record-hash" {
			t.Errorf("decision-record-sha512 %s: got %v, want pq-suite-mismatch/malformed-prev-record-hash", tc.name, ref)
		}

		cpClaims := copyMap(l.kTClaims)
		cpClaims["prevCheckpointHash"] = tc.val
		cp, _, err := signHybridCheckpointV3(cpClaims, issuer)
		if err != nil {
			t.Fatal(err)
		}
		cpRaw, _ := json.Marshal(cp)
		cpVal, _ := parsePresented(cpRaw)
		cpRef := verifyHybridCheckpointSha512Vector(cpVal, true, policy, ctyCheckpoint)
		if cpRef == nil || cpRef.code != "pq-suite-mismatch" || cpRef.detail != "malformed-prev-checkpoint-hash" {
			t.Errorf("checkpoint-sha512 %s: got %v, want pq-suite-mismatch/malformed-prev-checkpoint-hash", tc.name, cpRef)
		}
	}
}

func TestV3CheckpointTransitionMarks(t *testing.T) {
	keys, err := deriveV3Keys()
	if err != nil {
		t.Fatal(err)
	}
	l, err := buildV3Ledger(keys)
	if err != nil {
		t.Fatal(err)
	}
	issuer := keys.byName["issuer"]
	policy := []*pinPair{{name: "issuer", edSPKI: issuer.edSPKI, edRaw: issuer.edPub, mlSPKI: issuer.mlSPKI, mlKey: issuer.mlPriv.PublicKey()}}

	signCustomCp := func(payload []byte, presentedClaims map[string]any) jsVal {
		classic, err := signClassic(issuer.edPriv, issuer.edSPKI, payload, ctyCheckpoint)
		if err != nil {
			t.Fatal(err)
		}
		pq, err := signPQVersion2(issuer.mlPriv, issuer.mlSPKI, payload, classic, ctyCheckpoint)
		if err != nil {
			t.Fatal(err)
		}
		cp := classicCheckpointObj(presentedClaims, classic, issuer)
		raw, err := json.Marshal(map[string]any{"hybrid": 1, "checkpoint": cp, "pqCoseHex": hex.EncodeToString(pq)})
		if err != nil {
			t.Fatal(err)
		}
		v, err := parsePresented(raw)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}

	basePayloadWithRawTransition := func(trBytes []byte) []byte {
		base := copyMap(l.kTClaims)
		delete(base, "transition")
		tm := base["totals"].(map[string]string)
		totKvs := make([][2][]byte, 0, len(tm))
		for k, v := range tm {
			totKvs = append(totKvs, [2][]byte{encodeText(k), encodeText(v)})
		}
		encStrOrNull := func(v any) []byte {
			if v == nil {
				return encodeNull()
			}
			return encodeText(v.(string))
		}
		kvs := [][2][]byte{
			{encodeInt(-70101), encodeInt(base["epoch"].(int64))},
			{encodeInt(-70102), encodeInt(base["startMs"].(int64))},
			{encodeInt(-70103), encodeInt(base["endMs"].(int64))},
			{encodeInt(-70104), encodeInt(base["receiptCount"].(int64))},
			{encodeInt(-70105), encStrOrNull(base["chainHeadHash"])},
			{encodeInt(-70106), encodeMap(totKvs)},
			{encodeInt(-70107), encStrOrNull(base["prevCheckpointHash"])},
			{encodeInt(-70113), trBytes},
		}
		return encodeMap(kvs)
	}

	// 1. (null, 2) is accepted by Cedulon.
	{
		claims := copyMap(l.kTClaims)
		claims["transition"] = map[string]any{"v": int64(1), "kind": v3TransitionKind, "lastClassicSha512": nil, "classicCount": int64(2)}
		cp, _, err := signHybridCheckpointV3(claims, issuer)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(cp)
		v, _ := parsePresented(raw)
		if ref := verifyHybridCheckpointSha512Vector(v, true, policy, ctyCheckpoint); ref != nil {
			t.Errorf("(null, 2): got %v, want accepted", ref)
		}
	}

	// 2. classicCount = 2^53 - 1 (9007199254740991) is accepted.
	{
		claims := copyMap(l.kTClaims)
		claims["transition"] = map[string]any{"v": int64(1), "kind": v3TransitionKind, "lastClassicSha512": l.cLastSha512, "classicCount": int64(9007199254740991)}
		cp, _, err := signHybridCheckpointV3(claims, issuer)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(cp)
		v, _ := parsePresented(raw)
		if ref := verifyHybridCheckpointSha512Vector(v, true, policy, ctyCheckpoint); ref != nil {
			t.Errorf("2^53-1: got %v, want accepted", ref)
		}
	}

	// 3. Presented mark invalid cases: one member, three members, negative count, 2^53.
	for _, tc := range []struct {
		name string
		tr   map[string]any
	}{
		{"one member", map[string]any{"v": 1}},
		{"three members", map[string]any{"v": 1, "kind": v3TransitionKind, "classicCount": 2}},
		{"five members", map[string]any{"v": 1, "kind": v3TransitionKind, "lastClassicSha512": l.cLastSha512, "classicCount": 2, "extra": 1}},
		{"negative count", map[string]any{"v": 1, "kind": v3TransitionKind, "lastClassicSha512": l.cLastSha512, "classicCount": -1}},
		{"2^53 presented", map[string]any{"v": 1, "kind": v3TransitionKind, "lastClassicSha512": l.cLastSha512, "classicCount": int64(9007199254740992)}},
	} {
		claims := copyMap(l.kTClaims)
		claims["transition"] = tc.tr
		v := signCustomCp(checkpointCborSha512(l.kTClaims), claims)
		ref := verifyHybridCheckpointSha512Vector(v, true, policy, ctyCheckpoint)
		if ref == nil || ref.code != "pq-suite-mismatch" || ref.detail != "checkpoint-transition-invalid" {
			t.Errorf("%s: got %v, want pq-suite-mismatch/checkpoint-transition-invalid", tc.name, ref)
		}
	}

	// 4. Valid presented mark (2^53-1) with 2^53 in signed CBOR only -> decoder refuses -> claims.
	{
		presented := copyMap(l.kTClaims)
		presented["transition"] = map[string]any{"v": int64(1), "kind": v3TransitionKind, "lastClassicSha512": l.cLastSha512, "classicCount": int64(9007199254740991)}
		trOverflow := encodeMap([][2][]byte{
			{encodeText("classicCount"), encodeUint(0, 9007199254740992)},
			{encodeText("kind"), encodeText(v3TransitionKind)},
			{encodeText("lastClassicSha512"), encodeText(l.cLastSha512)},
			{encodeText("v"), encodeInt(1)},
		})
		v := signCustomCp(basePayloadWithRawTransition(trOverflow), presented)
		ref := verifyHybridCheckpointSha512Vector(v, true, policy, ctyCheckpoint)
		if ref == nil || ref.code != "pq-suite-mismatch" || ref.detail != "claims" {
			t.Errorf("2^53 signed only: got %v, want pq-suite-mismatch/claims", ref)
		}
	}

	// 5. Valid presented mark with signed mark breaking grammar (v: 2) -> checkpoint-transition-invalid.
	{
		presented := copyMap(l.kTClaims)
		trBadVer := encodeMap([][2][]byte{
			{encodeText("classicCount"), encodeInt(2)},
			{encodeText("kind"), encodeText(v3TransitionKind)},
			{encodeText("lastClassicSha512"), encodeText(l.cLastSha512)},
			{encodeText("v"), encodeInt(2)},
		})
		v := signCustomCp(basePayloadWithRawTransition(trBadVer), presented)
		ref := verifyHybridCheckpointSha512Vector(v, true, policy, ctyCheckpoint)
		if ref == nil || ref.code != "pq-suite-mismatch" || ref.detail != "checkpoint-transition-invalid" {
			t.Errorf("signed mark bad grammar: got %v, want pq-suite-mismatch/checkpoint-transition-invalid", ref)
		}
	}

	// 6. Valid presented mark with duplicate key inside signed -70113 -> checkpoint-transition-invalid.
	{
		presented := copyMap(l.kTClaims)
		var dup bytes.Buffer
		dup.WriteByte(0xa5) // map of 5
		dup.Write(encodeText("v"))
		dup.Write(encodeInt(1))
		dup.Write(encodeText("kind"))
		dup.Write(encodeText(v3TransitionKind))
		dup.Write(encodeText("kind"))
		dup.Write(encodeText(v3TransitionKind))
		dup.Write(encodeText("classicCount"))
		dup.Write(encodeInt(2))
		dup.Write(encodeText("lastClassicSha512"))
		dup.Write(encodeText(l.cLastSha512))
		v := signCustomCp(basePayloadWithRawTransition(dup.Bytes()), presented)
		ref := verifyHybridCheckpointSha512Vector(v, true, policy, ctyCheckpoint)
		if ref == nil || ref.code != "pq-suite-mismatch" || ref.detail != "checkpoint-transition-invalid" {
			t.Errorf("signed mark duplicate key: got %v, want pq-suite-mismatch/checkpoint-transition-invalid", ref)
		}
	}

	// 7. Presented classicCount changed from 2 to 3 while signed mark has 2 -> claims.
	{
		presented := copyMap(l.kTClaims)
		presented["transition"] = map[string]any{"v": int64(1), "kind": v3TransitionKind, "lastClassicSha512": l.cLastSha512, "classicCount": int64(3)}
		v := signCustomCp(checkpointCborSha512(l.kTClaims), presented)
		ref := verifyHybridCheckpointSha512Vector(v, true, policy, ctyCheckpoint)
		if ref == nil || ref.code != "pq-suite-mismatch" || ref.detail != "claims" {
			t.Errorf("presented count 3 vs signed 2: got %v, want pq-suite-mismatch/claims", ref)
		}
	}
}

func TestV3CheckTableAndUsageErrors(t *testing.T) {
	pins := filepath.Join(v3Dir, "pins")
	if err := checkV3Files(v3Dir, pins); err != nil {
		t.Fatalf("committed v3 files: %v", err)
	}
	// Unknown -record values and extract files given to record verifier must be usage errors (exit 2).
	cases := [][]string{
		{"verify", "-record", "effect-extract-sha512", "-receipt", filepath.Join(v3Dir, "x-t.json"), "-pins", pins},
		{"verify", "-record", "decision-record-classic", "-receipt", filepath.Join(v3Dir, "x-t.json"), "-pins", pins},
		{"verify", "-record", "decision-record-sha512", "-receipt", filepath.Join(v3Dir, "neg-x-64hex.json"), "-pins", pins},
		{"verify", "-record", "checkpoint-sha512", "-role", "receipt", "-receipt", filepath.Join(v3Dir, "k-t.json"), "-pins", pins},
		{"verify", "-record", "decision-record-sha512", "-role", "checkpoint", "-receipt", filepath.Join(v3Dir, "t.json"), "-pins", pins},
		{"verify", "-record", "decision-record-classic", "-role", "checkpoint", "-receipt", filepath.Join(v3Dir, "c-last.json"), "-pins", pins},
	}
	for _, args := range cases {
		if code := Main(args, nil); code != 2 {
			t.Errorf("Main(%v) = %d, want 2", args, code)
		}
	}
}

func captureMain(args []string) (int, string, string) {
	oldOut, oldErr := os.Stdout, os.Stderr
	rOut, wOut, err := os.Pipe()
	if err != nil {
		panic(err)
	}
	rErr, wErr, err := os.Pipe()
	if err != nil {
		panic(err)
	}
	os.Stdout, os.Stderr = wOut, wErr
	code := Main(args, nil)
	_ = wOut.Close()
	_ = wErr.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	out, _ := io.ReadAll(rOut)
	errb, _ := io.ReadAll(rErr)
	_ = rOut.Close()
	_ = rErr.Close()
	return code, string(out), string(errb)
}

func TestV3AuditFileUsageErrors(t *testing.T) {
	pins := filepath.Join(v3Dir, "pins")
	pinFile := filepath.Join(pins, "issuer.json")
	classic := filepath.Join(v3Dir, "range0-tail.json")
	hybrid := filepath.Join(v3Dir, "range-start.json")
	dir := t.TempDir()
	copied := filepath.Join(dir, "t.json")
	raw, err := os.ReadFile(hybrid)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(copied, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	cases := [][]string{
		{"verify", "-receipt", classic, "-pins", pinFile},
		{"verify", "-receipt", hybrid, "-pins", pinFile},
		{"verify", "-vector", "-receipt", classic, "-pins", pinFile},
		{"verify", "-vector", "-receipt", hybrid, "-pins", pinFile},
		{"verify", "-record", "decision-record-classic", "-receipt", classic, "-pins", pins},
		{"verify", "-record", "checkpoint-sha512", "-receipt", hybrid, "-pins", pins},
		{"verify", "-receipt", copied, "-pins", pinFile},
	}
	for _, args := range cases {
		code, stdout, stderr := captureMain(args)
		if code != 2 {
			t.Errorf("Main(%v) = %d, want 2 (%s)", args, code, stderr)
		}
		if stdout != "" {
			t.Errorf("Main(%v) stdout %q, want empty", args, stdout)
		}
		if !strings.Contains(stderr, v3AuditFileMessage) {
			t.Errorf("Main(%v) stderr %q, want audit-file usage", args, stderr)
		}
	}
	for _, rec := range []string{"range-audit-sha512", "range-audit-classic"} {
		code, stdout, stderr := captureMain([]string{"verify", "-record", rec, "-receipt", hybrid, "-pins", pins})
		if code != 2 || stdout != "" || !strings.Contains(stderr, "unknown -record") {
			t.Errorf("-record %s: code=%d stdout=%q stderr=%q", rec, code, stdout, stderr)
		}
	}
	code, stdout, stderr := captureMain([]string{"verify"})
	if code != 2 || stdout != "" {
		t.Errorf("missing flags: code=%d stdout=%q", code, stdout)
	}
	if strings.Contains(stderr, v3AuditFileMessage) {
		t.Errorf("missing flags reported the audit-file error: %s", stderr)
	}
}

func TestV3CheckpointTotals(t *testing.T) {
	keys, err := deriveV3Keys()
	if err != nil {
		t.Fatal(err)
	}
	l, err := buildV3Ledger(keys)
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		name     string
		claims   map[string]any
		coseHex  string
		allow    string
		deny     string
		deferCnt string
	}{
		{"k-last", l.kLastClaims, l.kLast["coseHex"].(string), "0", "2", "0"},
		{"k-last-short", l.kLastShortClaims, l.kLastShort["coseHex"].(string), "0", "1", "0"},
		{"k-t", l.kTClaims, l.kT["checkpoint"].(map[string]any)["coseHex"].(string), "0", "0", "0"},
		{"k-t-epoch0", l.kTEpoch0Claims, l.kTEpoch0["checkpoint"].(map[string]any)["coseHex"].(string), "0", "0", "0"},
		{"k-t-full", l.kTFullClaims, l.kTFull["checkpoint"].(map[string]any)["coseHex"].(string), "0", "1", "0"},
		{"k-t-epoch0-full", l.kTEpoch0FullClaims, l.kTEpoch0Full["checkpoint"].(map[string]any)["coseHex"].(string), "0", "2", "0"},
	}
	for _, tc := range want {
		tot, ok := tc.claims["totals"].(map[string]string)
		if !ok {
			t.Fatalf("%s: totals is not map[string]string", tc.name)
		}
		if len(tot) != 3 || tot["allow"] != tc.allow || tot["deny"] != tc.deny || tot["defer"] != tc.deferCnt {
			t.Errorf("%s: totals=%v, want allow=%s deny=%s defer=%s", tc.name, tot, tc.allow, tc.deny, tc.deferCnt)
		}
		a, _ := strconv.ParseInt(tot["allow"], 10, 64)
		d, _ := strconv.ParseInt(tot["deny"], 10, 64)
		f, _ := strconv.ParseInt(tot["defer"], 10, 64)
		rc := tc.claims["receiptCount"].(int64)
		if rc != a+d+f {
			t.Errorf("%s: receiptCount=%d != allow+deny+defer (%d)", tc.name, rc, a+d+f)
		}
		// Also verify the signed CBOR payload carries the exact same totals and receiptCount.
		raw, err := hex.DecodeString(tc.coseHex)
		if err != nil {
			t.Fatalf("%s: hex: %v", tc.name, err)
		}
		opened, err := openRecordCoseSha512(raw)
		if err != nil {
			t.Fatalf("%s: open: %v", tc.name, err)
		}
		decoded, err := checkpointObjectSha512(opened.payload)
		if err != nil {
			t.Fatalf("%s: decode payload: %v", tc.name, err)
		}
		decTot := decoded["totals"].(map[string]any)
		if len(decTot) != 3 || decTot["allow"] != tc.allow || decTot["deny"] != tc.deny || decTot["defer"] != tc.deferCnt {
			t.Errorf("%s: signed totals=%v, want allow=%s deny=%s defer=%s", tc.name, decTot, tc.allow, tc.deny, tc.deferCnt)
		}
		if int64(decoded["receiptCount"].(float64)) != rc {
			t.Errorf("%s: signed receiptCount=%v != %d", tc.name, decoded["receiptCount"], rc)
		}
	}
}

func TestV3LabelsAndPolicyRef(t *testing.T) {
	keys, err := deriveV3Keys()
	if err != nil {
		t.Fatal(err)
	}
	l, err := buildV3Ledger(keys)
	if err != nil {
		t.Fatal(err)
	}
	issuer := keys.byName["issuer"]
	policy := []*pinPair{{name: "issuer", edSPKI: issuer.edSPKI, edRaw: issuer.edPub, mlSPKI: issuer.mlSPKI, mlKey: issuer.mlPriv.PublicKey()}}

	// Literal hex: a classic half with blinded receipt cty + typ (16) -> content-type;
	// unchanged as PQ half -> pair-missing.
	const literalBlindedTypHex = "84582ca401320378226170706c69636174696f6e2f636564756c6f6e2d726563656970742b73642d63777404401001a04040"
	{
		doc := copyMap(l.t)
		rcpt := copyMap(doc["receipt"].(map[string]any))
		rcpt["coseHex"] = literalBlindedTypHex
		doc["receipt"] = rcpt
		raw, _ := json.Marshal(doc)
		v, _ := parsePresented(raw)
		if ref := verifyHybridDecisionSha512Vector(v, true, policy, ctyDecisionRecord); ref == nil || ref.code != "pq-suite-mismatch" || ref.detail != "content-type" {
			t.Errorf("t literal classic: got %v, want pq-suite-mismatch/content-type", ref)
		}
	}
	{
		doc := copyMap(l.t)
		doc["pqCoseHex"] = literalBlindedTypHex
		raw, _ := json.Marshal(doc)
		v, _ := parsePresented(raw)
		if ref := verifyHybridDecisionSha512Vector(v, true, policy, ctyDecisionRecord); ref == nil || ref.code != "pq-suite-mismatch" || ref.detail != "pair-missing" {
			t.Errorf("t literal pq: got %v, want pq-suite-mismatch/pair-missing", ref)
		}
	}
	{
		doc := copyMap(l.kT)
		cp := copyMap(doc["checkpoint"].(map[string]any))
		cp["coseHex"] = literalBlindedTypHex
		doc["checkpoint"] = cp
		raw, _ := json.Marshal(doc)
		v, _ := parsePresented(raw)
		if ref := verifyHybridCheckpointSha512Vector(v, true, policy, ctyCheckpoint); ref == nil || ref.code != "pq-suite-mismatch" || ref.detail != "content-type" {
			t.Errorf("k-t literal classic: got %v, want pq-suite-mismatch/content-type", ref)
		}
	}
	{
		doc := copyMap(l.kT)
		doc["pqCoseHex"] = literalBlindedTypHex
		raw, _ := json.Marshal(doc)
		v, _ := parsePresented(raw)
		if ref := verifyHybridCheckpointSha512Vector(v, true, policy, ctyCheckpoint); ref == nil || ref.code != "pq-suite-mismatch" || ref.detail != "pair-missing" {
			t.Errorf("k-t literal pq: got %v, want pq-suite-mismatch/pair-missing", ref)
		}
	}

	// Policy reference validation (issuerId and pins) on v3 hybrid records.
	tmp := t.TempDir()
	pins := filepath.Join(v3Dir, "pins")
	tRaw, err := os.ReadFile(filepath.Join(v3Dir, "t.json"))
	if err != nil {
		t.Fatal(err)
	}
	ktRaw, err := os.ReadFile(filepath.Join(v3Dir, "k-t.json"))
	if err != nil {
		t.Fatal(err)
	}
	writePolicyCase := func(name string, base []byte, rawIssuerJSON string, pinCount int) string {
		var doc map[string]any
		if err := json.Unmarshal(base, &doc); err != nil {
			t.Fatal(err)
		}
		pinList := make([]string, pinCount)
		for i := range pinList {
			pinList[i] = "issuer"
		}
		doc["input"].(map[string]any)["caller"].(map[string]any)["policy"] = map[string]any{
			"issuerId": "__PLACEHOLDER__",
			"pins":     pinList,
		}
		b, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		b = bytes.Replace(b, []byte(`"__PLACEHOLDER__"`), []byte(rawIssuerJSON), 1)
		p := filepath.Join(tmp, name+".json")
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, rec := range []struct {
		kind string
		base []byte
	}{
		{"decision-record-sha512", tRaw},
		{"checkpoint-sha512", ktRaw},
	} {
		cases := []struct {
			name   string
			issuer string
			pins   int
			wantOK bool
		}{
			{"empty", `""`, 1, false},
			{"lone-high", `"\uD800"`, 1, false},
			{"lone-low", `"\uDC00"`, 1, false},
			{"lf", `"a\nb"`, 1, false},
			{"nul", `"a\u0000b"`, 1, false},
			{"del", `"a\u007fb"`, 1, false},
			{"256-ascii", `"` + strings.Repeat("a", 256) + `"`, 1, true},
			{"257-ascii", `"` + strings.Repeat("a", 257) + `"`, 1, false},
			{"513-ascii", `"` + strings.Repeat("a", 513) + `"`, 1, false},
			{"256-cu-supp", `"` + strings.Repeat("\U0001F600", 128) + `"`, 1, true},
			{"257-cu-supp", `"` + strings.Repeat("\U0001F600", 128) + `a"`, 1, false},
			{"768-utf8-256-cu", `"` + strings.Repeat("\u20AC", 256) + `"`, 1, true},
			{"dup-pin", `"ok"`, 2, true},
			{"32-pins", `"ok"`, 32, true},
			{"33-pins", `"ok"`, 33, false},
		}
		for _, tc := range cases {
			p := writePolicyCase(rec.kind+"-"+tc.name, rec.base, tc.issuer, tc.pins)
			ref, err := verifyRecordFile(rec.kind, p, pins)
			if tc.wantOK {
				if err != nil || ref != nil {
					t.Errorf("%s %s: got ref=%v err=%v, want accepted", rec.kind, tc.name, ref, err)
				}
			} else {
				if err == nil {
					t.Errorf("%s %s: got err=nil (ref=%v), want usage error", rec.kind, tc.name, ref)
				}
			}
		}
	}
}
