package runner

import (
	"errors"
	"regexp"
	"sort"
	"unicode/utf8"
)

// Presented-claim checks follow packages/receipts and packages/checkpoint.
// Encoding, hash grammar, and canonical equality run before the signature.
// A receipt's base64 signature copy is an unsigned surface and is not read.

const nonceMinBytes = 16

var hashText = regexp.MustCompile(`^[0-9a-f]{64}$`)

func checkPresented(role string, nested *jsonObject, payload []byte) error {
	// `encoding` is an acceptance condition of a Spend Receipt and is not read
	// on a checkpoint (core-06, Changes since -05).
	if role != "checkpoint" {
		enc, ok := nested.get("encoding")
		if !ok || enc.kind != jsStr || enc.s != "cose" {
			return errors.New("receipt-encoding")
		}
	}
	presented, ok := nested.get("claims")
	if !ok || presented.kind != jsObj {
		return errors.New("claims")
	}
	if role == "checkpoint" {
		if err := hashOK(presented.obj, "chainHeadHash", true); err != nil {
			return err
		}
		if err := hashOK(presented.obj, "prevCheckpointHash", true); err != nil {
			return err
		}
		decoded, err := checkpointObject(payload)
		if err != nil || !sameJCS(decoded, presented) {
			return errors.New("claims")
		}
		return nil
	}
	if role != "receipt" {
		return errors.New("role")
	}
	if err := noManifestOK(presented.obj); err != nil {
		return err
	}
	if err := hashOK(presented.obj, "policyHash", false); err != nil {
		return err
	}
	if err := hashOK(presented.obj, "manifestHash", true); err != nil {
		return err
	}
	if err := hashOK(presented.obj, "prevReceiptHash", true); err != nil {
		return err
	}
	decoded, err := receiptObject(payload)
	if err != nil || !sameJCS(decoded, presented) {
		return errors.New("claims")
	}
	nonce, _ := decoded["nonce"].(string)
	if len(nonce) < nonceMinBytes {
		return errors.New("nonce-too-short")
	}
	return nil
}

func noManifestOK(m *jsonObject) error {
	flag, has := m.get("noManifest")
	if !has || flag.kind != jsBool {
		return errors.New("no-manifest")
	}
	manifest, hasManifest := m.get("manifestHash")
	if flag.b != (hasManifest && manifest.kind == jsNull) {
		return errors.New("no-manifest")
	}
	return nil
}

func hashOK(m *jsonObject, field string, nullable bool) error {
	value, has := m.get(field)
	if has && value.kind == jsNull && nullable {
		return nil
	}
	if has && value.kind == jsStr && hashText.MatchString(value.s) {
		return nil
	}
	return errors.New(malformedHash(field))
}

func malformedHash(field string) string {
	switch field {
	case "policyHash":
		return "malformed-policy-hash"
	case "manifestHash":
		return "malformed-manifest-hash"
	case "prevReceiptHash":
		return "malformed-prev-receipt-hash"
	case "chainHeadHash":
		return "malformed-chain-head-hash"
	case "prevCheckpointHash":
		return "malformed-prev-checkpoint-hash"
	default:
		return "malformed-hash"
	}
}

func receiptObject(payload []byte) (map[string]any, error) {
	v, err := decodeCbor(payload)
	if err != nil || v.kind != kindMap {
		return nil, errors.New("claims")
	}
	payer, err := needText(v, -70001)
	if err != nil {
		return nil, err
	}
	payee, err := needText(v, -70002)
	if err != nil {
		return nil, err
	}
	amount, err := needText(v, -70003)
	if err != nil {
		return nil, err
	}
	currency, err := needText(v, -70004)
	if err != nil {
		return nil, err
	}
	policy, err := needText(v, -70005)
	if err != nil {
		return nil, err
	}
	manifest, err := needTextOrNull(v, -70006)
	if err != nil {
		return nil, err
	}
	noManifest, err := needBool(v, -70007)
	if err != nil {
		return nil, err
	}
	rail, err := needTextOrNull(v, -70008)
	if err != nil {
		return nil, err
	}
	timestamp, err := needUint(v, -70009)
	if err != nil {
		return nil, err
	}
	nonce, err := needText(v, -70010)
	if err != nil {
		return nil, err
	}
	prev, err := needTextOrNull(v, -70011)
	if err != nil {
		return nil, err
	}
	outcome, err := needText(v, -70012)
	if err != nil || (outcome != "settled" && outcome != "aborted") {
		return nil, errors.New("claims")
	}
	return map[string]any{
		"payer":           payer,
		"payee":           payee,
		"amount":          amount,
		"currency":        currency,
		"policyHash":      policy,
		"manifestHash":    manifest,
		"noManifest":      noManifest,
		"x402PaymentRef":  rail,
		"timestampMs":     timestamp,
		"nonce":           nonce,
		"prevReceiptHash": prev,
		"outcome":         outcome,
	}, nil
}

func checkpointObject(payload []byte) (map[string]any, error) {
	v, err := decodeCbor(payload)
	if err != nil || v.kind != kindMap {
		return nil, errors.New("claims")
	}
	epoch, err := needUint(v, -70101)
	if err != nil {
		return nil, err
	}
	start, err := needUint(v, -70102)
	if err != nil {
		return nil, err
	}
	end, err := needUint(v, -70103)
	if err != nil {
		return nil, err
	}
	count, err := needUint(v, -70104)
	if err != nil {
		return nil, err
	}
	head, err := needTextOrNull(v, -70105)
	if err != nil {
		return nil, err
	}
	totals, err := needTotals(v, -70106)
	if err != nil {
		return nil, err
	}
	prev, err := needTextOrNull(v, -70107)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"epoch":              epoch,
		"startMs":            start,
		"endMs":              end,
		"receiptCount":       count,
		"chainHeadHash":      head,
		"totals":             totals,
		"prevCheckpointHash": prev,
	}, nil
}

func needText(m cborVal, key int64) (string, error) {
	v, ok := mapInt(m, key)
	if !ok || v.kind != kindText {
		return "", errors.New("claims")
	}
	return v.text, nil
}

func needTextOrNull(m cborVal, key int64) (any, error) {
	v, ok := mapInt(m, key)
	if !ok {
		return nil, errors.New("claims")
	}
	if v.kind == kindNull {
		return nil, nil
	}
	if v.kind != kindText {
		return nil, errors.New("claims")
	}
	return v.text, nil
}

func needBool(m cborVal, key int64) (bool, error) {
	v, ok := mapInt(m, key)
	if !ok || v.kind != kindBool {
		return false, errors.New("claims")
	}
	return v.tf, nil
}

func needUint(m cborVal, key int64) (float64, error) {
	v, ok := mapInt(m, key)
	if !ok || v.kind != kindUint {
		return 0, errors.New("claims")
	}
	return float64(v.uint), nil
}

func needTotals(m cborVal, key int64) (any, error) {
	v, ok := mapInt(m, key)
	if !ok {
		return nil, errors.New("claims")
	}
	if v.kind == kindNull {
		return nil, nil
	}
	if v.kind != kindMap {
		return nil, errors.New("claims")
	}
	out := map[string]any{}
	for _, pair := range v.pairs {
		if pair.key.kind != kindText || pair.val.kind != kindText {
			return nil, errors.New("claims")
		}
		out[pair.key.text] = pair.val.text
	}
	return out, nil
}

func sameJCS(decoded map[string]any, presented jsVal) bool {
	left, err := canon(anyToJS(decoded))
	if err != nil {
		return false
	}
	right, err := canon(presented)
	if err != nil {
		return false
	}
	return left == right
}

// The v2 record decoders. Each reads the labels of its record, applies the
// rules its note states for the record alone (sorted and unique arrays, the
// text bounds, the label set), and returns the signed claims. The checks
// follow packages/receipts/src/erasure.ts and dispute.ts; an error's text is
// the reference's code where the reference names one.

const (
	recordMaxRows  = 256
	recordMaxNames = 32
)

var claimName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*$`)

// erasableClaims are the claim names an erasure record may list.
var erasableClaims = map[string]bool{"amount": true, "currency": true, "payee": true, "payer": true, "x402PaymentRef": true}

var erasureBases = map[string]bool{"retention-ended": true, "subject-request": true}

// structuralClaims is STRUCTURAL_CLAIMS of dispute.ts: never disclosed.
var structuralClaims = map[string]bool{
	"policyHash": true, "manifestHash": true, "noManifest": true, "timestampMs": true,
	"nonce": true, "prevReceiptHash": true, "outcome": true,
}

// disputeCheckClaims is DISPUTE_CHECK_CLAIMS of dispute.ts: the redactable
// receipt claims each control-field row reads.
var disputeCheckClaims = map[string][]string{
	"chain":                  {},
	"window":                 {},
	"count":                  {},
	"totals":                 {"amount", "currency"},
	"checkpoint-head":        {},
	"checkpoint-chain":       {},
	"equivocation":           {},
	"manifest-terms":         {"amount", "currency", "payee"},
	"manifest-cover":         {},
	"manifest-pin":           {},
	"manifest-body":          {},
	"hash-grammar":           {},
	"ref-sieve":              {"x402PaymentRef"},
	"boundary":               {"amount", "currency", "x402PaymentRef"},
	"duplicate-ref":          {"x402PaymentRef"},
	"duplicate-nonce":        {"x402PaymentRef"},
	"step-8-match":           {"amount", "currency", "x402PaymentRef"},
	"step-8-completeness":    {"x402PaymentRef"},
	"repeated-ref":           {"amount", "currency", "x402PaymentRef"},
	"beneficiary":            {"payee"},
	"counterparty-unbound":   {},
	"countersign":            {"payee"},
	"delivery":               {},
	"aborted":                {},
	"extract-rows":           {},
	"extract-signature":      {},
	"extract-scope":          {},
	"issuer-pin":             {},
	"retention-audience":     {},
	"checkpoint-time-anchor": {},
	"extract-time-anchor":    {},
	"witness":                {},
	"receipt-payload":        {"amount", "currency", "payee", "payer", "x402PaymentRef"},
	"decision-match":         {},
	"decision-expects-row":   {},
	"decision-duplicate-ref": {},
	"decision-aggregate":     {},
	"decision-chain":         {},
	"decision-window":        {},
}

type claimRow struct {
	hash  string
	names []string
}

type erasureClaims struct {
	receiptHashes []string
	rows          []claimRow
	erasedAtMs    float64
	basis         string
	signer        string
}

type disclosureClaims struct {
	disputeID        string
	recipient        string
	receiptHashes    []string
	rows             []claimRow
	createdMs        float64
	retentionUntilMs float64
	openingHash      string
}

type openingClaims struct {
	disputeID     string
	receiptHashes []string
	opener        string
	parties       []string
	rows          []claimRow
	checks        []string
}

// recordMap decodes a payload and requires a map with exactly these labels.
func recordMap(payload []byte, labels []int64, shape string) (cborVal, error) {
	v, err := decodeCbor(payload)
	if err != nil {
		return cborVal{}, err
	}
	if v.kind != kindMap {
		return cborVal{}, errors.New(shape)
	}
	return v, nil
}

func exactRecordLabels(m cborVal, labels []int64) bool {
	if len(m.pairs) != len(labels) {
		return false
	}
	for _, label := range labels {
		if _, ok := mapInt(m, label); !ok {
			return false
		}
	}
	return true
}

func cborTexts(m cborVal, label int64) ([]string, bool) {
	v, ok := mapInt(m, label)
	if !ok || v.kind != kindArr {
		return nil, false
	}
	out := make([]string, len(v.arr))
	for i, item := range v.arr {
		if item.kind != kindText {
			return nil, false
		}
		out[i] = item.text
	}
	return out, true
}

func cborRows(m cborVal, label int64) ([]claimRow, bool) {
	v, ok := mapInt(m, label)
	if !ok || v.kind != kindArr {
		return nil, false
	}
	out := make([]claimRow, len(v.arr))
	for i, item := range v.arr {
		if item.kind != kindArr || len(item.arr) != 2 || item.arr[0].kind != kindText || item.arr[1].kind != kindArr {
			return nil, false
		}
		names := make([]string, len(item.arr[1].arr))
		for j, n := range item.arr[1].arr {
			if n.kind != kindText {
				return nil, false
			}
			names[j] = n.text
		}
		out[i] = claimRow{hash: item.arr[0].text, names: names}
	}
	return out, true
}

// cborNumber is a CBOR integer as the JavaScript number it decodes to.
func cborNumber(m cborVal, label int64) (float64, bool) {
	v, ok := mapInt(m, label)
	if !ok || (v.kind != kindUint && v.kind != kindNint) {
		return 0, false
	}
	return float64(v.asInt()), true
}

func cborText(m cborVal, label int64) (string, bool) {
	v, ok := mapInt(m, label)
	if !ok || v.kind != kindText {
		return "", false
	}
	return v.text, true
}

func isUintClaim(n float64) bool {
	return n >= 0 && n <= maxSafe && n == float64(int64(n))
}

// sortedUnique is the sorted copy of a list, or false for a repeat.
func sortedUnique(list []string) ([]string, bool) {
	out := append([]string(nil), list...)
	sort.Strings(out)
	for i := 1; i < len(out); i++ {
		if out[i] == out[i-1] {
			return nil, false
		}
	}
	return out, true
}

func sameList(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// textOK is textOk of dispute.ts: 1 to max UTF-16 code units, well formed,
// no control character.
func textOK(s string, max int) bool {
	if !utf8.ValidString(s) {
		return false
	}
	units := 0
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
		units++
		if r >= 0x10000 {
			units++
		}
	}
	return units >= 1 && units <= max
}

// normalizeErasure is normalize(claims, true) of erasure.ts: every array
// already in sorted order and without repeats.
func normalizeErasure(c erasureClaims) error {
	if len(c.receiptHashes) < 1 || len(c.receiptHashes) > recordMaxRows {
		return errors.New("receiptHashes")
	}
	for _, h := range c.receiptHashes {
		if !hashText.MatchString(h) {
			return errors.New("receiptHashes")
		}
	}
	if sorted, ok := sortedUnique(c.receiptHashes); !ok || !sameList(sorted, c.receiptHashes) {
		return errors.New("receiptHashes order")
	}
	if len(c.rows) != len(c.receiptHashes) {
		return errors.New("claims")
	}
	rowHashes := make([]string, len(c.rows))
	for i, row := range c.rows {
		if !hashText.MatchString(row.hash) || len(row.names) < 1 || len(row.names) > recordMaxNames {
			return errors.New("claims")
		}
		for _, n := range row.names {
			if !erasableClaims[n] {
				return errors.New("claims")
			}
		}
		if sorted, ok := sortedUnique(row.names); !ok || !sameList(sorted, row.names) {
			return errors.New("claims order")
		}
		rowHashes[i] = row.hash
	}
	if sorted, ok := sortedUnique(rowHashes); !ok || !sameList(sorted, rowHashes) || !sameList(sorted, c.receiptHashes) {
		return errors.New("claims rows")
	}
	if !isUintClaim(c.erasedAtMs) || !erasureBases[c.basis] || !hashText.MatchString(c.signer) {
		return errors.New("fields")
	}
	return nil
}

// erasurePayloadClaims is fromPayload of erasure.ts (labels -70901..-70905).
func erasurePayloadClaims(payload []byte) (erasureClaims, error) {
	labels := []int64{-70901, -70902, -70903, -70904, -70905}
	m, err := recordMap(payload, labels, "erasure-shape")
	if err != nil {
		return erasureClaims{}, err
	}
	if !exactRecordLabels(m, labels) {
		return erasureClaims{}, errors.New("labels")
	}
	hashes, ok1 := cborTexts(m, -70901)
	rows, ok2 := cborRows(m, -70902)
	erased, ok3 := cborNumber(m, -70903)
	basis, ok4 := cborText(m, -70904)
	signer, ok5 := cborText(m, -70905)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
		return erasureClaims{}, errors.New("types")
	}
	c := erasureClaims{receiptHashes: hashes, rows: rows, erasedAtMs: erased, basis: basis, signer: signer}
	return c, normalizeErasure(c)
}

func jsTexts(v jsVal) ([]string, bool) {
	if v.kind != jsArr {
		return nil, false
	}
	out := make([]string, len(v.arr))
	for i, item := range v.arr {
		if item.kind != jsStr {
			return nil, false
		}
		out[i] = item.s
	}
	return out, true
}

// erasurePresentedClaims is normalize(presented, true) of erasure.ts: only
// the five members, rows with only receiptHash and claims.
func erasurePresentedClaims(v jsVal) (erasureClaims, error) {
	if v.kind != jsObj || !onlyMembers(v.obj, "receiptHashes", "claims", "erasedAtMs", "basis", "signer") {
		return erasureClaims{}, errors.New("members")
	}
	hashesVal, ok1 := v.obj.get("receiptHashes")
	rowsVal, ok2 := v.obj.get("claims")
	erased, ok3 := v.obj.get("erasedAtMs")
	basis, ok4 := v.obj.get("basis")
	signer, ok5 := v.obj.get("signer")
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
		return erasureClaims{}, errors.New("members")
	}
	hashes, ok := jsTexts(hashesVal)
	if !ok || rowsVal.kind != jsArr || erased.kind != jsNum || basis.kind != jsStr || signer.kind != jsStr {
		return erasureClaims{}, errors.New("types")
	}
	rows := make([]claimRow, len(rowsVal.arr))
	for i, item := range rowsVal.arr {
		if item.kind != jsObj || !onlyMembers(item.obj, "receiptHash", "claims") {
			return erasureClaims{}, errors.New("row")
		}
		h, okH := item.obj.get("receiptHash")
		namesVal, okN := item.obj.get("claims")
		names, okT := jsTexts(namesVal)
		if !okH || h.kind != jsStr || !okN || !okT {
			return erasureClaims{}, errors.New("row")
		}
		rows[i] = claimRow{hash: h.s, names: names}
	}
	c := erasureClaims{receiptHashes: hashes, rows: rows, erasedAtMs: erased.n, basis: basis.s, signer: signer.s}
	return c, normalizeErasure(c)
}

func sameRows(a, b []claimRow) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].hash != b[i].hash || !sameList(a[i].names, b[i].names) {
			return false
		}
	}
	return true
}

func sameErasureClaims(a, b erasureClaims) bool {
	return a.erasedAtMs == b.erasedAtMs && a.basis == b.basis && a.signer == b.signer &&
		sameList(a.receiptHashes, b.receiptHashes) && sameRows(a.rows, b.rows)
}

// disputeHashes is hashesOf of dispute.ts.
func disputeHashes(list []string) error {
	if len(list) < 1 {
		return errors.New("dispute-shape")
	}
	for _, h := range list {
		if !hashText.MatchString(h) {
			return errors.New("malformed-receipt-hash")
		}
	}
	if _, ok := sortedUnique(list); !ok || len(list) > recordMaxRows {
		return errors.New("dispute-shape")
	}
	return nil
}

// disputeRows is rowsOf and namesOf of dispute.ts, with the order check of
// orderedRows: rows sorted by receipt hash, names sorted, each hash listed.
func disputeRows(rows []claimRow, hashes []string) error {
	if len(rows) != len(hashes) {
		return errors.New("dispute-shape")
	}
	rowHashes := make([]string, len(rows))
	for i, row := range rows {
		if !hashText.MatchString(row.hash) {
			return errors.New("malformed-receipt-hash")
		}
		if len(row.names) > recordMaxNames {
			return errors.New("dispute-shape")
		}
		for _, n := range row.names {
			if len(n) > 64 || !claimName.MatchString(n) {
				return errors.New("dispute-shape")
			}
		}
		if _, ok := sortedUnique(row.names); !ok {
			return errors.New("dispute-shape")
		}
		rowHashes[i] = row.hash
	}
	sortedRows, ok := sortedUnique(rowHashes)
	if !ok {
		return errors.New("dispute-shape")
	}
	listed := map[string]bool{}
	for _, h := range rowHashes {
		listed[h] = true
	}
	for _, h := range hashes {
		if !listed[h] {
			return errors.New("dispute-shape")
		}
	}
	if !sameList(sortedRows, rowHashes) {
		return errors.New("dispute-shape")
	}
	for _, row := range rows {
		if sorted, _ := sortedUnique(row.names); !sameList(sorted, row.names) {
			return errors.New("dispute-shape")
		}
	}
	return nil
}

func disputeID(id string, allowEmpty bool) error {
	if id == "" {
		if allowEmpty {
			return nil
		}
		return errors.New("missing-dispute-id")
	}
	if !textOK(id, 256) {
		return errors.New("dispute-shape")
	}
	return nil
}

// disclosurePayloadClaims is disclosureFromPayload of dispute.ts (labels
// -70701..-70707); allowEmpty admits an empty disputeId, as the claims check
// inside the envelope does.
func disclosurePayloadClaims(payload []byte, allowEmpty bool) (disclosureClaims, error) {
	labels := []int64{-70701, -70702, -70703, -70704, -70705, -70706, -70707}
	m, err := recordMap(payload, labels, "dispute-shape")
	if err != nil {
		return disclosureClaims{}, err
	}
	id, ok := cborText(m, -70701)
	if !ok || (id == "" && !allowEmpty) {
		return disclosureClaims{}, errors.New("missing-dispute-id")
	}
	if !exactRecordLabels(m, labels) {
		return disclosureClaims{}, errors.New("dispute-shape")
	}
	recipient, ok1 := cborText(m, -70702)
	hashes, ok2 := cborTexts(m, -70703)
	rows, ok3 := cborRows(m, -70704)
	created, ok4 := cborNumber(m, -70705)
	until, ok5 := cborNumber(m, -70706)
	openingHash, ok6 := cborText(m, -70707)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 {
		return disclosureClaims{}, errors.New("dispute-shape")
	}
	if err := disputeID(id, allowEmpty); err != nil {
		return disclosureClaims{}, err
	}
	if !hashText.MatchString(recipient) {
		return disclosureClaims{}, errors.New("malformed-thumbprint")
	}
	if err := disputeHashes(hashes); err != nil {
		return disclosureClaims{}, err
	}
	if err := disputeRows(rows, hashes); err != nil {
		return disclosureClaims{}, err
	}
	if !isUintClaim(created) || !isUintClaim(until) || !hashText.MatchString(openingHash) {
		return disclosureClaims{}, errors.New("dispute-shape")
	}
	if sorted, _ := sortedUnique(hashes); !sameList(sorted, hashes) {
		return disclosureClaims{}, errors.New("dispute-shape")
	}
	return disclosureClaims{disputeID: id, recipient: recipient, receiptHashes: hashes, rows: rows, createdMs: created, retentionUntilMs: until, openingHash: openingHash}, nil
}

// openingPayloadClaims is openingFromPayload of dispute.ts (labels
// -70601..-70606).
func openingPayloadClaims(payload []byte) (openingClaims, error) {
	labels := []int64{-70601, -70602, -70603, -70604, -70605, -70606}
	m, err := recordMap(payload, labels, "dispute-shape")
	if err != nil {
		return openingClaims{}, err
	}
	id, ok := cborText(m, -70601)
	if !ok || id == "" {
		return openingClaims{}, errors.New("missing-dispute-id")
	}
	if !exactRecordLabels(m, labels) {
		return openingClaims{}, errors.New("dispute-shape")
	}
	hashes, ok1 := cborTexts(m, -70602)
	opener, ok2 := cborText(m, -70603)
	parties, ok3 := cborTexts(m, -70604)
	rows, ok4 := cborRows(m, -70605)
	checks, ok5 := cborTexts(m, -70606)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
		return openingClaims{}, errors.New("dispute-shape")
	}
	if err := disputeID(id, false); err != nil {
		return openingClaims{}, err
	}
	if err := disputeHashes(hashes); err != nil {
		return openingClaims{}, err
	}
	if !hashText.MatchString(opener) {
		return openingClaims{}, errors.New("malformed-thumbprint")
	}
	for _, p := range parties {
		if !hashText.MatchString(p) {
			return openingClaims{}, errors.New("malformed-thumbprint")
		}
	}
	if _, ok := sortedUnique(parties); !ok || len(parties) > recordMaxRows {
		return openingClaims{}, errors.New("dispute-shape")
	}
	if err := disputeRows(rows, hashes); err != nil {
		return openingClaims{}, err
	}
	for _, c := range checks {
		if !textOK(c, 64) {
			return openingClaims{}, errors.New("dispute-shape")
		}
		if _, known := disputeCheckClaims[c]; !known {
			return openingClaims{}, errors.New("unknown-check")
		}
	}
	sortedChecks, ok := sortedUnique(checks)
	if !ok || len(checks) > recordMaxRows {
		return openingClaims{}, errors.New("dispute-shape")
	}
	sortedHashes, _ := sortedUnique(hashes)
	sortedParties, _ := sortedUnique(parties)
	if !sameList(sortedHashes, hashes) || !sameList(sortedParties, parties) || !sameList(sortedChecks, checks) {
		return openingClaims{}, errors.New("dispute-shape")
	}
	return openingClaims{disputeID: id, receiptHashes: hashes, opener: opener, parties: parties, rows: rows, checks: checks}, nil
}

func textsJS(list []string) []any {
	out := make([]any, len(list))
	for i, s := range list {
		out[i] = s
	}
	return out
}

func rowsJS(rows []claimRow) []any {
	out := make([]any, len(rows))
	for i, row := range rows {
		out[i] = map[string]any{"receiptHash": row.hash, "claims": textsJS(row.names)}
	}
	return out
}

// disclosureJS is plainDisclosure of the signed claims, as JSON data.
func disclosureJS(c disclosureClaims) jsVal {
	return anyToJS(map[string]any{
		"disputeId": c.disputeID, "recipient": c.recipient, "receiptHashes": textsJS(c.receiptHashes),
		"claims": rowsJS(c.rows), "createdMs": c.createdMs, "retentionUntilMs": c.retentionUntilMs, "openingHash": c.openingHash,
	})
}

// openingJS is plainOpening of the signed claims, as JSON data.
func openingJS(c openingClaims) jsVal {
	return anyToJS(map[string]any{
		"disputeId": c.disputeID, "receiptHashes": textsJS(c.receiptHashes), "opener": c.opener,
		"parties": textsJS(c.parties), "claims": rowsJS(c.rows), "checks": textsJS(c.checks),
	})
}

// plainRecordJS is plainDisclosure / plainOpening of presented claims: the
// named members only, string lists kept as strings, rows as receiptHash and
// claims. Another member is not compared.
func plainRecordJS(o *jsonObject, values, lists []string) (jsVal, bool) {
	out := &jsonObject{vals: map[string]jsVal{}}
	put := func(k string, v jsVal) {
		out.keys = append(out.keys, k)
		out.vals[k] = v
	}
	for _, k := range values {
		v, ok := o.get(k)
		if !ok {
			return jsVal{}, false
		}
		put(k, v)
	}
	for _, k := range lists {
		v, ok := o.get(k)
		if _, isText := jsTexts(v); !ok || !isText {
			return jsVal{}, false
		}
		put(k, v)
	}
	rowsVal, ok := o.get("claims")
	if !ok || rowsVal.kind != jsArr {
		return jsVal{}, false
	}
	rows := make([]jsVal, len(rowsVal.arr))
	for i, row := range rowsVal.arr {
		if row.kind != jsObj {
			return jsVal{}, false
		}
		h, okH := row.obj.get("receiptHash")
		names, okN := row.obj.get("claims")
		if _, isText := jsTexts(names); !okH || h.kind != jsStr || !okN || !isText {
			return jsVal{}, false
		}
		rows[i] = jsVal{kind: jsObj, obj: &jsonObject{keys: []string{"receiptHash", "claims"}, vals: map[string]jsVal{"receiptHash": h, "claims": names}}}
	}
	put("claims", jsVal{kind: jsArr, arr: rows})
	return jsVal{kind: jsObj, obj: out}, true
}

func plainDisclosureJS(o *jsonObject) (jsVal, bool) {
	return plainRecordJS(o, []string{"disputeId", "recipient", "createdMs", "retentionUntilMs", "openingHash"}, []string{"receiptHashes"})
}

func plainOpeningJS(o *jsonObject) (jsVal, bool) {
	return plainRecordJS(o, []string{"disputeId", "opener"}, []string{"receiptHashes", "parties", "checks"})
}
