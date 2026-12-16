package runner

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// The countersign, inclusion, rail-extract, effect-extract and blinded-holder
// directories of v2: the records parts A2, A3 and A6 made hybrid. The first
// four have a sibling form: the ML-DSA-87 half is one more member beside the
// 0.23.0 signature. The blinded holder has the wrapper form, and its
// presented receipt carries the holder's own ML-DSA-87 half. Each directory
// holds the changes of the design note's table, adapted to the form; the
// rail extract and the blinded holder add their record-specific files.
// `expected` is null here; the TypeScript reference writes it.

const (
	v2WindowEndMs   = v2CreatedMs + 86400000
	v2EventMs       = v2CreatedMs + 1000
	v2HolderAud     = "cedulon-pq-v2 verifier"
	rfc9162Alg      = "rfc9162-sha256"
	countersignLbl  = -70401
	holderPqCnfLbl  = -71101
	redactedKeysLbl = 59
)

// Content types of the sibling records (packages/cose/src/cose.ts).
const (
	ctyCountersign   = "application/cedulon-countersign+cbor"
	ctyInclusion     = "application/cedulon-inclusion+cbor"
	ctyRailExtract   = "application/cedulon-rail-extract+json"
	ctyEffectExtract = "application/cedulon-effect-extract+json"
)

var pairAlgs = [2]int64{algEd25519, algMLDSA87}

// signHalves signs payload with ed's Ed25519 key and the classic octets with
// ml's ML-DSA-87 key, both with content type cty. With badDigest the PQ
// half's pair digest is over other octets: the last bit of the true digest
// flipped.
func signHalves(ed, ml *v2Signer, payload []byte, cty string, badDigest bool) ([]byte, []byte, error) {
	classic, err := signClassic(ed.edPriv, ed.edSPKI, payload, cty)
	if err != nil {
		return nil, nil, err
	}
	digest := sha384(classic)
	if badDigest {
		digest[len(digest)-1] ^= 0x01
	}
	pq, _, err := signPQDigest(ml.mlPriv, ml.mlSPKI, payload, cty, digest)
	if err != nil {
		return nil, nil, err
	}
	return classic, pq, nil
}

// flipLastOctet changes the last octet of a COSE_Sign1 in hex: the last
// octet of its signature.
func flipLastOctet(coseHex string) (string, error) {
	b, err := hex.DecodeString(coseHex)
	if err != nil || len(b) == 0 {
		return "", errors.New("cose hex")
	}
	b[len(b)-1] ^= 0x01
	return hex.EncodeToString(b), nil
}

// siblingVariants are the design note's changes for a sibling form. sign
// builds the presented object with the classic half by ed and the PQ half by
// ml, the PQ half (and the classic half, where it has one) with content type
// cty. unsigned is neg-claims.json's change of the positive object.
type siblingVariants struct {
	record, verify, cty, signer, evidence, pqMember string
	sign                                            func(ed, ml *v2Signer, cty string, badDigest bool) (map[string]any, error)
	unsigned                                        func(positive map[string]any) map[string]any
}

func (sv siblingVariants) put(dir, name string, obj any, policy map[string]any) error {
	return writeVector(dir, name, sv.record, sv.verify, map[string]any{sv.evidence: obj}, map[string]any{"policy": policy})
}

func (sv siblingVariants) write(dir string, keys *v2Keys) (map[string]any, error) {
	signer, other := keys.byName[sv.signer], keys.byName["other"]
	if signer == nil {
		return nil, fmt.Errorf("%s: %q is not a v2 signer", sv.record, sv.signer)
	}
	own := policyRef(sv.signer)
	positive, err := sv.sign(signer, signer, sv.cty, false)
	if err != nil {
		return nil, err
	}
	if err := sv.put(dir, "positive.json", positive, own); err != nil {
		return nil, err
	}
	// A sibling form's absent half is the member as the empty string: the
	// object with the member removed is neg-legacy.json.
	empty := copyMap(positive)
	empty[sv.pqMember] = ""
	for _, name := range []string{"neg-pq-absent.json", "neg-pq-empty.json"} {
		if err := sv.put(dir, name, empty, own); err != nil {
			return nil, err
		}
	}
	legacy := copyMap(positive)
	delete(legacy, sv.pqMember)
	if err := sv.put(dir, "neg-legacy.json", legacy, own); err != nil {
		return nil, err
	}
	changed := copyMap(positive)
	if changed[sv.pqMember], err = flipLastOctet(positive[sv.pqMember].(string)); err != nil {
		return nil, err
	}
	if err := sv.put(dir, "neg-pq-signature.json", changed, own); err != nil {
		return nil, err
	}
	variants := []struct {
		name     string
		ed, ml   *v2Signer
		cty      string
		bad      bool
		policyOf map[string]any
	}{
		{"neg-content-type.json", signer, signer, ctyReceipt, false, own},
		{"neg-pair-digest.json", signer, signer, sv.cty, true, own},
		{"neg-unpinned-pair.json", other, other, sv.cty, false, own},
		{"neg-mixed-pair.json", signer, other, sv.cty, false, policyRef(sv.signer, "other")},
	}
	for _, v := range variants {
		obj, err := sv.sign(v.ed, v.ml, v.cty, v.bad)
		if err != nil {
			return nil, err
		}
		if err := sv.put(dir, v.name, obj, v.policyOf); err != nil {
			return nil, err
		}
	}
	return positive, sv.put(dir, "neg-claims.json", sv.unsigned(positive), own)
}

// v2ReceiptClaims are the claims of the 0.23.0 receipt the issuer signs for
// the countersign and inclusion files.
func v2ReceiptClaims() (receiptClaims, map[string]any) {
	c := receiptClaims{
		Payer: "cedulon-pq-v2 payer", Payee: "cedulon-pq-v2 payee", Amount: "2", Currency: "EUR",
		PolicyHash: labelHex("cedulon-pq-v2 policy"), NoManifest: true, X402PaymentRef: "cedulon-pq-v2 rail ref",
		TimestampMs: v2CreatedMs, Nonce: "cedulon-pq-v2 receipt nonce", Outcome: "settled",
	}
	claims := map[string]any{
		"payer": c.Payer, "payee": c.Payee, "amount": c.Amount, "currency": c.Currency, "policyHash": c.PolicyHash,
		"manifestHash": nil, "noManifest": true, "x402PaymentRef": c.X402PaymentRef, "timestampMs": c.TimestampMs,
		"nonce": c.Nonce, "prevReceiptHash": nil, "outcome": c.Outcome,
	}
	return c, claims
}

// v2Receipt is the issuer's 0.23.0 classic receipt: the presented object and
// its COSE octets.
func v2Receipt(issuer *v2Signer) (map[string]any, []byte, error) {
	c, claims := v2ReceiptClaims()
	classic, err := signClassic(issuer.edPriv, issuer.edSPKI, receiptPayload(c), ctyReceipt)
	if err != nil {
		return nil, nil, err
	}
	out, err := classicObject(claims, classic, issuer, true)
	return out, classic, err
}

// writeCountersigns writes the countersign files: the issuer's receipt,
// countersigned by the payee's pair.
func writeCountersigns(dir string, keys *v2Keys) error {
	receipt, receiptCose, err := v2Receipt(keys.byName["issuer"])
	if err != nil {
		return err
	}
	payload := encodeMap([][2][]byte{{encodeInt(countersignLbl), encodeBstr(receiptCose)}})
	sv := siblingVariants{
		record: "countersign", verify: "verifyHybridCounterSignature", cty: ctyCountersign,
		signer: "payee", evidence: "receipt", pqMember: "counterPqCoseHex",
		sign: func(ed, ml *v2Signer, cty string, bad bool) (map[string]any, error) {
			classic, pq, err := signHalves(ed, ml, payload, cty, bad)
			if err != nil {
				return nil, err
			}
			out := copyMap(receipt)
			out["counterCoseHex"] = hex.EncodeToString(classic)
			out["payeePublicKeyPem"] = ed.pins.Ed25519SpkiPem
			out["counterPqCoseHex"] = hex.EncodeToString(pq)
			return out, nil
		},
		// The receipt's presented claims gain a member; the countersignature
		// covers the receipt's COSE octets.
		unsigned: func(positive map[string]any) map[string]any {
			claims := copyMap(positive["claims"].(map[string]any))
			claims["unsigned"] = "not in the signed payload"
			out := copyMap(positive)
			out["claims"] = claims
			return out
		},
	}
	_, err = sv.write(dir, keys)
	return err
}

// writeInclusions writes the inclusion files: the witness envelope of a
// one-leaf RFC 9162 tree over the classic octets of the issuer's receipt, as
// registerHybrid lays it out.
func writeInclusions(dir string, keys *v2Keys) error {
	_, statement, err := v2Receipt(keys.byName["issuer"])
	if err != nil {
		return err
	}
	statementHash := hex.EncodeToString(sha256Sum(statement))
	leafHash := hex.EncodeToString(sha256Sum(append([]byte{0x00}, statement...)))
	// A one-leaf tree's head is its leaf hash; the audit path is empty.
	treeHead := leafHash
	payload := encodeMap([][2][]byte{
		{encodeInt(1), encodeText(statementHash)},
		{encodeInt(2), encodeInt(0)},
		{encodeInt(3), encodeText(treeHead)},
		{encodeInt(4), encodeInt(1)},
		{encodeInt(5), encodeText(rfc9162Alg)},
	})
	sv := siblingVariants{
		record: "inclusion", verify: "verifyHybridInclusionEnvelope", cty: ctyInclusion,
		signer: "witness", evidence: "receipt", pqMember: "witnessPqCoseHex",
		sign: func(ed, ml *v2Signer, cty string, bad bool) (map[string]any, error) {
			classic, pq, err := signHalves(ed, ml, payload, cty, bad)
			if err != nil {
				return nil, err
			}
			return map[string]any{
				"statementHash": statementHash, "leafHash": leafHash, "index": 0, "treeHead": treeHead,
				"treeSize": 1, "alg": rfc9162Alg, "issuerPublicKeyPem": ed.pins.Ed25519SpkiPem,
				"coseHex":          hex.EncodeToString(classic),
				"inclusionProof":   map[string]any{"leafIndex": 0, "treeSize": 1, "siblings": []any{}, "alg": rfc9162Alg},
				"witnessPqCoseHex": hex.EncodeToString(pq),
			}, nil
		},
		// The envelope's presented claims are its top-level members.
		unsigned: func(positive map[string]any) map[string]any {
			out := copyMap(positive)
			out["unsigned"] = "not in the signed payload"
			return out
		},
	}
	_, err = sv.write(dir, keys)
	return err
}

// jcsOctets is canonical(v): the RFC 8785 octets of a JSON value.
func jcsOctets(v any) ([]byte, error) {
	text, err := canon(anyToJS(v))
	if err != nil {
		return nil, err
	}
	return []byte(text), nil
}

// anchoredOctets is anchoredExtractOctets: RFC 8785 of { body, signature,
// spki }, with signature as standard padded base64 and spki the base64 of the
// carried key's SPKI DER.
func anchoredOctets(body any, sig []byte, spki []byte) ([]byte, error) {
	return jcsOctets(map[string]any{
		"body":      body,
		"signature": base64.StdEncoding.EncodeToString(sig),
		"spki":      base64.StdEncoding.EncodeToString(spki),
	})
}

// signedExtract is a hybrid extract of body: signature by ed over the RFC
// 8785 octets of body, publicKeyPem ed's key, and the PQ half by ml with
// content type cty over pqPayload (the same octets when nil) and the pair
// digest over the anchored octets.
func signedExtract(body map[string]any, ed, ml *v2Signer, cty string, badDigest bool, pqPayload []byte) (map[string]any, error) {
	payload, err := jcsOctets(body)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(ed.edPriv, payload)
	anchored, err := anchoredOctets(body, sig, ed.edSPKI)
	if err != nil {
		return nil, err
	}
	digest := sha384(anchored)
	if badDigest {
		digest[len(digest)-1] ^= 0x01
	}
	if pqPayload == nil {
		pqPayload = payload
	}
	pq, _, err := signPQDigest(ml.mlPriv, ml.mlSPKI, pqPayload, cty, digest)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"body": body, "signature": base64.StdEncoding.EncodeToString(sig),
		"publicKeyPem": ed.pins.Ed25519SpkiPem, "pqCoseHex": hex.EncodeToString(pq),
	}, nil
}

func extractVariants(record, verify, cty, signer string, body map[string]any) siblingVariants {
	return siblingVariants{
		record: record, verify: verify, cty: cty, signer: signer, evidence: "extract", pqMember: "pqCoseHex",
		sign: func(ed, ml *v2Signer, cty string, bad bool) (map[string]any, error) {
			return signedExtract(body, ed, ml, cty, bad, nil)
		},
		// body is the extract's presented claims and what both halves sign.
		unsigned: func(positive map[string]any) map[string]any {
			changed := copyMap(positive["body"].(map[string]any))
			changed["unsigned"] = "not in the signed payload"
			out := copyMap(positive)
			out["body"] = changed
			return out
		},
	}
}

func v2RailBody() map[string]any {
	return map[string]any{
		"accountId": "cedulon-pq-v2 account", "railId": "cedulon-pq-v2 rail",
		"windowStartMs": float64(v2CreatedMs), "windowEndMs": float64(v2WindowEndMs),
		"settlements": []any{map[string]any{
			"ref": "cedulon-pq-v2 settlement", "amount": "2", "currency": "EUR", "timestampMs": float64(v2EventMs),
		}},
	}
}

func v2EffectBody() map[string]any {
	return map[string]any{
		"deciderId": "cedulon-pq-v2 decider", "channelId": "cedulon-pq-v2 channel",
		"windowStartMs": float64(v2CreatedMs), "windowEndMs": float64(v2WindowEndMs),
		"effects": []any{map[string]any{
			"ref": "cedulon-pq-v2 effect ref", "effectHash": labelHex("cedulon-pq-v2 effect"),
			"effectClass": "payment", "timestampMs": float64(v2EventMs),
		}},
	}
}

// reversedJSON is the body's JSON with its members in reverse order at every
// level: the same values, not the RFC 8785 octets.
func reversedJSON(v any) string {
	switch t := v.(type) {
	case map[string]any:
		names := make([]string, 0, len(t))
		for name := range t {
			names = append(names, name)
		}
		sort.Sort(sort.Reverse(sort.StringSlice(names)))
		parts := make([]string, len(names))
		for i, name := range names {
			parts[i] = fmt.Sprintf("%q:%s", name, reversedJSON(t[name]))
		}
		return "{" + strings.Join(parts, ",") + "}"
	case []any:
		parts := make([]string, len(t))
		for i, item := range t {
			parts[i] = reversedJSON(item)
		}
		return "[" + strings.Join(parts, ",") + "]"
	default:
		text, err := canon(anyToJS(t))
		if err != nil {
			panic(err)
		}
		return text
	}
}

// writeRailExtracts writes the rail-extract files, signed by the rail's pair,
// and the two record-specific files.
func writeRailExtracts(dir string, keys *v2Keys) error {
	body := v2RailBody()
	sv := extractVariants("rail-extract", "verifyHybridRailExtract", ctyRailExtract, "rail", body)
	positive, err := sv.write(dir, keys)
	if err != nil {
		return err
	}
	own := policyRef("rail")
	removed := copyMap(positive)
	delete(removed, "signature")
	if err := sv.put(dir, "neg-signature-removed.json", removed, own); err != nil {
		return err
	}
	rail := keys.byName["rail"]
	other, err := signedExtract(body, rail, rail, ctyRailExtract, false, []byte(reversedJSON(body)))
	if err != nil {
		return err
	}
	return sv.put(dir, "neg-payload.json", other, own)
}

// writeEffectExtracts writes the effect-extract files, signed by the
// channel's pair.
func writeEffectExtracts(dir string, keys *v2Keys) error {
	_, err := extractVariants("effect-extract", "verifyHybridEffectExtract", ctyEffectExtract, "effect", v2EffectBody()).write(dir, keys)
	return err
}

// holderCredential states how one blinded-holder file is built from the
// positive: the issuer halves' signers, content type and pair digest, the
// credential's cnf and claim -71101, the presented disclosures, and where
// the holder's PQ half sits.
type holderCredential struct {
	ed, ml    *v2Signer
	cty       string
	badDigest bool
	// cnf and pqCnf are the claim values; pqCnf nil leaves claim -71101 out.
	cnf, pqCnf []byte
	// forged adds a disclosure whose digest the payload does not list.
	forged bool
	// holderPq is "receipt", "wrapper", or "" (no holder PQ half).
	holderPq string
	// aud is the KBT audience. Empty is v2HolderAud.
	aud string
}

var holderRedactable = []string{"payer", "payee", "amount", "currency", "x402PaymentRef"}

var holderLabels = map[string]int64{"payer": -70001, "payee": -70002, "amount": -70003, "currency": -70004, "x402PaymentRef": -70008}

var holderValues = map[string]string{
	"payer": "cedulon-pq-v2 payer", "payee": "cedulon-pq-v2 payee", "amount": "2", "currency": "EUR",
	"x402PaymentRef": "cedulon-pq-v2 rail ref",
}

// holderRevealed are the claims the positive presentation discloses.
var holderRevealed = []string{"amount", "currency"}

func holderSalt(label string) []byte { return append([]byte(nil), seed(label)[:16]...) }

// akpCoseKey is claim -71101's value for an ML-DSA-87 key: a map whose only
// member, 1, is the AKP COSE_Key (kty 7, alg -50, pub).
func akpCoseKey(mlSPKI []byte) []byte {
	return encodeMap([][2][]byte{{encodeInt(1), akpKeyOnly(mlSPKI)}})
}

// edCoseKey is an Ed25519 OKP COSE_Key.
func edCoseKey(raw ed25519.PublicKey) []byte {
	return encodeMap([][2][]byte{
		{encodeInt(1), encodeInt(1)},
		{encodeInt(-1), encodeInt(6)},
		{encodeInt(-2), encodeBstr(raw)},
	})
}

// buildHolderPresentation is one blinded-holder presentation: the credential
// issued to the holder, the issuer's PQ half over the issued octets, the
// holder's KBT presenting the disclosures, and the holder's PQ half over the
// KBT.
func buildHolderPresentation(holder *v2Signer, c holderCredential) (map[string]any, error) {
	var disclosures [][]byte
	var digests [][]byte
	for _, name := range holderRedactable {
		inner := encodeArray([][]byte{encodeBstr(holderSalt("cedulon-pq-v2 holder salt " + name)), encodeText(holderValues[name]), encodeInt(holderLabels[name])})
		digests = append(digests, sha256Sum(encodeBstr(inner)))
		for _, shown := range holderRevealed {
			if shown == name {
				disclosures = append(disclosures, inner)
			}
		}
	}
	for n := 0; n < 2; n++ {
		inner := encodeArray([][]byte{encodeBstr(holderSalt(fmt.Sprintf("cedulon-pq-v2 holder decoy %d", n)))})
		digests = append(digests, sha256Sum(encodeBstr(inner)))
	}
	if c.forged {
		disclosures = append(disclosures, encodeArray([][]byte{
			encodeBstr(holderSalt("cedulon-pq-v2 holder salt unsigned")), encodeText("cedulon-pq-v2 unsigned"), encodeInt(holderLabels["payer"]),
		}))
	}
	sort.Slice(digests, func(i, j int) bool { return string(digests[i]) < string(digests[j]) })
	digestItems := make([][]byte, len(digests))
	for i, d := range digests {
		digestItems[i] = encodeBstr(d)
	}
	kvs := [][2][]byte{
		{encodeInt(-70005), encodeText(labelHex("cedulon-pq-v2 policy"))},
		{encodeInt(-70006), encodeNull()},
		{encodeInt(-70007), encodeBool(true)},
		{encodeInt(-70009), encodeInt(int64(v2CreatedMs))},
		{encodeInt(-70010), encodeText("cedulon-pq-v2 holder nonce")},
		{encodeInt(-70011), encodeNull()},
		{encodeInt(-70012), encodeText("settled")},
		{encodeInt(1), encodeText("cedulon:issuer:" + thumbOf(c.ed))},
		{encodeInt(2), encodeText("cedulon:holder:" + thumbOf(holder))},
		{encodeInt(8), c.cnf},
	}
	if c.pqCnf != nil {
		kvs = append(kvs, [2][]byte{encodeInt(holderPqCnfLbl), c.pqCnf})
	}
	kvs = append(kvs, [2][]byte{{0xf8, redactedKeysLbl}, encodeArray(digestItems)})
	payload := encodeMap(kvs)
	issuedHeader := protectedHeaderCrit(algEd25519, kidOf(c.ed.edSPKI), c.cty, nil, nil, false, [][2][]byte{
		{encodeInt(16), encodeInt(293)},
		{encodeInt(170), encodeInt(-16)},
	})
	issued, err := signEd(c.ed.edPriv, issuedHeader, payload)
	if err != nil {
		return nil, err
	}
	digest := sha384(issued)
	if c.badDigest {
		digest[len(digest)-1] ^= 0x01
	}
	pq, _, err := signPQDigest(c.ml.mlPriv, c.ml.mlSPKI, payload, c.cty, digest)
	if err != nil {
		return nil, err
	}
	opened, err := openSign1(issued)
	if err != nil {
		return nil, err
	}
	shown := make([][]byte, len(disclosures))
	for i, d := range disclosures {
		shown[i] = encodeBstr(d)
	}
	kcwt := encodeArray([][]byte{
		encodeBstr(opened.protected),
		encodeMap([][2][]byte{{encodeInt(17), encodeArray(shown)}}),
		encodeBstr(opened.payload),
		encodeBstr(opened.signature),
	})
	aud := c.aud
	if aud == "" {
		aud = v2HolderAud
	}
	cti := sha256Sum([]byte("cedulon-pq-v2 holder kbt cti"))
	kbtPayload := encodeMap([][2][]byte{
		{encodeInt(3), encodeText(aud)},
		{encodeInt(7), encodeBstr(append([]byte(nil), cti[:16]...))},
	})
	kbtHeader := protectedHeaderCrit(algEd25519, kidOf(holder.edSPKI), ctyKBT, nil, nil, false, [][2][]byte{
		{encodeInt(16), encodeInt(294)},
		{encodeInt(13), kcwt},
	})
	kbt, err := signEd(holder.edPriv, kbtHeader, kbtPayload)
	if err != nil {
		return nil, err
	}
	holderPq, _, err := signPQ(holder.mlPriv, holder.mlSPKI, kbtPayload, kbt, ctyKBT, algMLDSA87, pairAlgs, "")
	if err != nil {
		return nil, err
	}
	receipt := map[string]any{"encoding": "cose", "coseHex": hex.EncodeToString(kbt)}
	out := map[string]any{"hybrid": 1, "receipt": receipt, "pqCoseHex": hex.EncodeToString(pq)}
	switch c.holderPq {
	case "receipt":
		receipt["holderPqCoseHex"] = hex.EncodeToString(holderPq)
	case "wrapper":
		out["holderPqCoseHex"] = hex.EncodeToString(holderPq)
	}
	return out, nil
}

// writeBlindedHolders writes the blinded-holder files: a credential the
// issuer's pair issues to a hybrid holder, presented by the holder's pair to
// the caller's audience.
func writeBlindedHolders(dir string, keys *v2Keys) error {
	issuer, holder, other := keys.byName["issuer"], keys.byName["holder"], keys.byName["other"]
	cnf := encodeMap([][2][]byte{{encodeInt(1), edCoseKey(holder.edPub)}})
	base := holderCredential{ed: issuer, ml: issuer, cty: ctyBlindedReceipt, cnf: cnf, pqCnf: akpCoseKey(holder.mlSPKI), holderPq: "receipt"}
	put := func(name string, presentation any, policy map[string]any) error {
		return writeVector(dir, name, "blinded-holder", "verifyHybridHolderPresentation",
			map[string]any{"presentation": presentation}, map[string]any{"policy": policy, "aud": v2HolderAud})
	}
	own := policyRef("issuer")
	positive, err := buildHolderPresentation(holder, base)
	if err != nil {
		return err
	}
	if err := put("positive.json", positive, own); err != nil {
		return err
	}
	absent := copyMap(positive)
	delete(absent, "pqCoseHex")
	if err := put("neg-pq-absent.json", absent, own); err != nil {
		return err
	}
	empty := copyMap(positive)
	empty["pqCoseHex"] = ""
	if err := put("neg-pq-empty.json", empty, own); err != nil {
		return err
	}
	if err := put("neg-legacy.json", positive["receipt"], own); err != nil {
		return err
	}
	changed := copyMap(positive)
	if changed["pqCoseHex"], err = flipLastOctet(positive["pqCoseHex"].(string)); err != nil {
		return err
	}
	if err := put("neg-pq-signature.json", changed, own); err != nil {
		return err
	}
	variants := []struct {
		name   string
		change func(c *holderCredential)
		policy map[string]any
	}{
		{"neg-content-type.json", func(c *holderCredential) { c.cty = ctyReceipt }, own},
		{"neg-pair-digest.json", func(c *holderCredential) { c.badDigest = true }, own},
		{"neg-unpinned-pair.json", func(c *holderCredential) { c.ed, c.ml = other, other }, own},
		{"neg-mixed-pair.json", func(c *holderCredential) { c.ml = other }, policyRef("issuer", "other")},
		{"neg-claims.json", func(c *holderCredential) { c.forged = true }, own},
		{"neg-classic-holder.json", func(c *holderCredential) { c.pqCnf = nil }, own},
		{"neg-holder-in-cnf.json", func(c *holderCredential) {
			// The second revision's form: the ML-DSA-87 key as cnf member 2.
			c.cnf = encodeMap([][2][]byte{{encodeInt(1), edCoseKey(holder.edPub)}, {encodeInt(2), akpKeyOnly(holder.mlSPKI)}})
			c.pqCnf = nil
		}, own},
		{"neg-holder-key.json", func(c *holderCredential) { c.pqCnf = encodeMap([][2][]byte{{encodeInt(1), edCoseKey(holder.edPub)}}) }, own},
		{"neg-holder-absent.json", func(c *holderCredential) { c.holderPq = "" }, own},
		{"neg-holder-on-wrapper.json", func(c *holderCredential) { c.holderPq = "wrapper" }, own},
	}
	for _, v := range variants {
		c := base
		v.change(&c)
		presentation, err := buildHolderPresentation(holder, c)
		if err != nil {
			return err
		}
		if err := put(v.name, presentation, v.policy); err != nil {
			return err
		}
	}
	return nil
}

// akpKeyOnly is the AKP COSE_Key itself, member 1 of akpCoseKey.
func akpKeyOnly(mlSPKI []byte) []byte {
	return encodeMap([][2][]byte{
		{encodeInt(1), encodeInt(7)},
		{encodeInt(3), encodeInt(algMLDSA87)},
		{encodeInt(-1), encodeBstr(mlSPKI[len(mlDsa87SpkiPrefix):])},
	})
}
