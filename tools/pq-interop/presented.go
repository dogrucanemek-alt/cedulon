package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strings"
)

// Presented-claim checks follow packages/receipts and packages/checkpoint.
// Encoding, hash grammar, and canonical equality run before the signature,
// and a receipt's base64 copy is compared with the classic COSE signature.

const nonceMinBytes = 16

var hashText = regexp.MustCompile(`^[0-9a-f]{64}$`)

func checkPresented(role string, nested nestedJSON, payload []byte) error {
	if nested.Encoding != "cose" {
		if role == "checkpoint" {
			return errors.New("checkpoint-encoding")
		}
		return errors.New("receipt-encoding")
	}
	presented, err := claimsObject(nested.Claims)
	if err != nil {
		return err
	}
	if role == "checkpoint" {
		if err := hashOK(presented, "chainHeadHash", true); err != nil {
			return err
		}
		if err := hashOK(presented, "prevCheckpointHash", true); err != nil {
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
	if err := noManifestOK(presented); err != nil {
		return err
	}
	if err := hashOK(presented, "policyHash", false); err != nil {
		return err
	}
	if err := hashOK(presented, "manifestHash", true); err != nil {
		return err
	}
	if err := hashOK(presented, "prevReceiptHash", true); err != nil {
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

func signatureCopy(presented string, sig []byte) error {
	if presented == "" || len(presented) > 256 {
		return errors.New("signature-copy")
	}
	decoded, err := base64.StdEncoding.DecodeString(presented)
	if err != nil {
		return errors.New("signature-copy")
	}
	if base64.StdEncoding.EncodeToString(decoded) != presented || !bytes.Equal(decoded, sig) {
		return errors.New("signature-copy")
	}
	return nil
}

func claimsObject(raw json.RawMessage) (map[string]any, error) {
	if len(raw) == 0 {
		return nil, errors.New("claims")
	}
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, errors.New("claims")
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("claims")
	}
	return object, nil
}

func noManifestOK(m map[string]any) error {
	flag, has := m["noManifest"]
	boolean, ok := flag.(bool)
	if !has || !ok {
		return errors.New("no-manifest")
	}
	manifest, hasManifest := m["manifestHash"]
	if boolean != (hasManifest && manifest == nil) {
		return errors.New("no-manifest")
	}
	return nil
}

func hashOK(m map[string]any, field string, nullable bool) error {
	value, has := m[field]
	if has && value == nil && nullable {
		return nil
	}
	text, isText := value.(string)
	if has && isText && hashText.MatchString(text) {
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

func sameJCS(decoded map[string]any, presented map[string]any) bool {
	left, err := jcs(decoded)
	if err != nil {
		return false
	}
	right, err := jcs(presented)
	if err != nil {
		return false
	}
	return left == right
}

func jcs(v any) (string, error) {
	var b strings.Builder
	if err := writeJCS(&b, v); err != nil {
		return "", err
	}
	return b.String(), nil
}

func writeJCS(b *strings.Builder, v any) error {
	if v == nil {
		b.WriteString("null")
		return nil
	}
	switch t := v.(type) {
	case bool, string, float64:
		raw, err := json.Marshal(t)
		if err != nil {
			return err
		}
		b.Write(raw)
		return nil
	case map[string]any:
		keys := make([]string, 0, len(t))
		for key := range t {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, key := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			raw, err := json.Marshal(key)
			if err != nil {
				return err
			}
			b.Write(raw)
			b.WriteByte(':')
			if err := writeJCS(b, t[key]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
		return nil
	case []any:
		b.WriteByte('[')
		for i, item := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeJCS(b, item); err != nil {
				return err
			}
		}
		b.WriteByte(']')
		return nil
	default:
		return errors.New("claims")
	}
}
