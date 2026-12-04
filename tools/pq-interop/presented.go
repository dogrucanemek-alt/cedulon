package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"regexp"
)

// Presented-claim checks follow packages/receipts and packages/checkpoint.
// Encoding, hash grammar, and canonical equality run before the signature,
// and a receipt's base64 copy is compared with the classic COSE signature.

const nonceMinBytes = 16

var hashText = regexp.MustCompile(`^[0-9a-f]{64}$`)

func checkPresented(role string, nested *jsonObject, payload []byte) error {
	enc, ok := nested.get("encoding")
	if !ok || enc.kind != jsStr || enc.s != "cose" {
		if role == "checkpoint" {
			return errors.New("checkpoint-encoding")
		}
		return errors.New("receipt-encoding")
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
