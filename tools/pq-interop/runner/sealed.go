package runner

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/mlkem"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

// The sealed directory. One disclosure record lists two blinded receipts.
// Each receipt is sealed once, under the recipient's ML-KEM-1024-P384 key.
// A second record lists one receipt that names claim -71101, sealed as the
// compact triple. expected is null here; the TypeScript reference writes it.

const (
	sealedAlg       = -65601
	sealedPadBlock  = 1024
	sealedPlainMax  = 14336
	sealedCipherMax = sealedPlainMax + 16
	ekLength        = mlkem.EncapsulationKeySize1024 + 97
	redactedKeys    = 59
	decoyCount      = 2
)

var sealedChecks = []v2Check{
	{"positive.json", "", "", true},
	{"neg-pq-absent.json", "pq-signature-missing", "pq-absent", false},
	{"neg-ciphertext.json", "disclosure-open-failed", "hpke", false},
	{"neg-aad.json", "disclosure-open-failed", "hpke", false},
	{"neg-kid.json", "disclosure-kid", "kid", false},
	{"neg-statement-hash.json", "disclosure-statement-hash", "kemStatementHash", false},
	{"neg-alg.json", "disclosure-alg", "alg", false},
	{"neg-detached.json", "disclosure-encoding", "ciphertext", false},
	{"positive-holder.json", "", "", true},
	{"neg-holder-missing.json", "pq-signature-missing", "pq-absent", false},
	{"neg-holder-changed.json", "pq-signature-bad", "pq-verify", false},
	{"neg-issuer-payload.json", "disclosure-encoding", "detached", false},
}

// sealedProvenance is the sealed section of PROVENANCE.md. The tool line
// above it stays "Go 1.27"; this line keeps the patch the files were sealed with.
func sealedProvenance(version string) []string {
	return []string{
		"- sealed-go: " + version,
		"- The twelve files are sealed under the ChaCha8 stream",
		"  `testing/cryptotest.SetGlobalRandom` installs for",
		"  `binary.BigEndian.Uint64` of the first eight octets of SHA-256 of",
		"  `" + v2KemEphemeralLabel + "`. The generator reads that stream",
		"  itself, because the DRBG testing hook is reachable only from",
		"  `testing/cryptotest`. On " + version + " the bytes match `crypto/hpke`",
		"  `NewSender` under `SetGlobalRandom` with that seed, and two",
		"  generations write the same twelve files. The pq job compares those",
		"  files byte for byte when its `go version` is " + version + ", and by",
		"  verdict otherwise.",
	}
}

var sealedRow = recordRow{
	verify:   "openSealedDisclosure",
	evidence: []string{"record", "opening", "sealed"},
	caller: map[string]string{
		"recordPolicy": "policy", "receiptPolicy": "policy",
		"kemStatementHash": "value", "recipientSeed": "value",
		"roots": "dispute-roots", "heldReceiptHashes": "value",
	},
}

type builtReceipt struct {
	hash      string
	hashRaw   []byte
	plaintext []byte
	names     []string
}

type sealParts struct {
	object map[string]any
	header []byte
	ek     []byte
	ct     []byte
}

// sealedEncap encapsulates one plaintext under the recipient public key.
// enc is the encapsulated key and ct the ciphertext.
type sealedEncap func(pub hpke.PublicKey, aad, plaintext []byte) (enc, ct []byte, err error)

func writeSealedRecords(dir string, keys *v2Keys) error {
	return writeSealedRecordsWith(dir, keys, nil)
}

func writeSealedRecordsWith(dir string, keys *v2Keys, seal sealedEncap) error {
	issuer := keys.byName["issuer"]
	recipient := keys.byName["recipient"]
	holder := keys.byName["holder"]
	payee := keys.byName["payee"]
	kem := hpke.MLKEM1024P384()
	priv, err := kem.NewPrivateKey(keys.kemRecipient)
	if err != nil {
		return err
	}
	pub := priv.PublicKey()
	if len(pub.Bytes()) != ekLength {
		return fmt.Errorf("KEM public key is %d octets", len(pub.Bytes()))
	}
	receipts, err := buildSealedReceipts(issuer, holder, thumbOf(recipient))
	if err != nil {
		return err
	}
	sort.Slice(receipts, func(i, j int) bool { return receipts[i].hash < receipts[j].hash })
	hashes := make([]string, len(receipts))
	rows := make([]claimRow, len(receipts))
	for i, r := range receipts {
		hashes[i] = r.hash
		names := append([]string(nil), r.names...)
		sort.Strings(names)
		rows[i] = claimRow{hash: r.hash, names: names}
	}
	opening := openingClaims{
		disputeID: v2DisputeID, receiptHashes: hashes, opener: thumbOf(issuer),
		parties: []string{thumbOf(recipient)}, rows: rows, checks: []string{"manifest-terms"},
	}
	openingCose, err := signClassic(issuer.edPriv, issuer.edSPKI, openingPayload(opening), ctyDisputeOpening)
	if err != nil {
		return err
	}
	openingObj, err := classicObject(openingJSON(opening), openingCose, issuer, false)
	if err != nil {
		return err
	}
	disclosure := disclosureClaims{
		disputeID: v2DisputeID, recipient: thumbOf(recipient), receiptHashes: hashes, rows: rows,
		createdMs: v2CreatedMs, retentionUntilMs: v2RetentionEnd,
		openingHash: hex.EncodeToString(sha256Sum(openingCose)),
	}
	recordObj, classic, err := signedRecord(disclosurePayload(disclosure), disclosureJSON(disclosure), issuer, issuer, ctyDisclosureRecord)
	if err != nil {
		return err
	}
	recordHash := sha256Sum(classic)
	statement, err := kemStatementHash(recipient, pub.Bytes(), sha256Sum(openingCose))
	if err != nil {
		return err
	}
	compact, err := prepareCompactSeal(issuer, holder, recipient, pub.Bytes())
	if err != nil {
		return err
	}
	// Encapsulation starts here, after both records, so both generations
	// consume randomness in the same order: the two receipts, the ciphertext
	// sealed under the other record hash, then the four compact plaintexts.
	// A nil seal reads the ChaCha8 stream SetGlobalRandom installs for the
	// kem ephemeral seed.
	if seal == nil {
		rnd := newSealedRandom(v2SealedSeed(keys.kemEphemeral))
		seal = func(pub hpke.PublicKey, aad, plaintext []byte) (enc, ct []byte, err error) {
			return sealMLKEM1024P384(pub, rnd, aad, plaintext)
		}
	}
	kid := thumbOf(recipient)
	sealed := make([]sealParts, len(receipts))
	for i, r := range receipts {
		sealed[i], err = sealOne(issuer, pub, seal, kid, statement, r.hashRaw, recordHash, r.plaintext)
		if err != nil {
			return err
		}
	}
	other := bytes.Repeat([]byte{0xff}, 32)
	wrongAAD, err := sealOne(issuer, pub, seal, kid, statement, receipts[0].hashRaw, other, receipts[0].plaintext)
	if err != nil {
		return err
	}
	caller := map[string]any{
		"recordPolicy": policyRef("issuer"), "receiptPolicy": policyRef("issuer"),
		"kemStatementHash": hex.EncodeToString(statement), "recipientSeed": v2KemRecipientLabel,
		"roots": map[string]any{
			"issuer": []string{"issuer"}, "payee": []string{"recipient"}, "arbiter": []string{},
		},
		"heldReceiptHashes": hashes,
	}
	evidence := map[string]any{"record": recordObj, "opening": openingObj}
	put := func(name string, first, second map[string]any) error {
		ev := copyMap(evidence)
		ev["sealed"] = []any{first, second}
		return writeVector(dir, name, "sealed", sealedRow.verify, ev, caller)
	}
	second := sealed[1].object
	if err := put("positive.json", sealed[0].object, second); err != nil {
		return err
	}
	absent := copyMap(sealed[0].object)
	delete(absent, "pqCoseHex")
	if err := put("neg-pq-absent.json", absent, second); err != nil {
		return err
	}
	flipped := append([]byte(nil), sealed[0].ct...)
	flipped[len(flipped)-1] ^= 0x01
	changed, err := signEncrypt0(issuer, sealed[0].header, sealed[0].ek, flipped, false)
	if err != nil {
		return err
	}
	if err := put("neg-ciphertext.json", changed, second); err != nil {
		return err
	}
	if err := put("neg-aad.json", wrongAAD.object, second); err != nil {
		return err
	}
	wrongKid, err := signEncrypt0(issuer, encrypt0Protected(sealedAlg, thumbOf(payee), statement, receipts[0].hashRaw), sealed[0].ek, sealed[0].ct, false)
	if err != nil {
		return err
	}
	if err := put("neg-kid.json", wrongKid, second); err != nil {
		return err
	}
	stmt := append([]byte(nil), statement...)
	stmt[0] ^= 0xff
	wrongStmt, err := signEncrypt0(issuer, encrypt0Protected(sealedAlg, kid, stmt, receipts[0].hashRaw), sealed[0].ek, sealed[0].ct, false)
	if err != nil {
		return err
	}
	if err := put("neg-statement-hash.json", wrongStmt, second); err != nil {
		return err
	}
	wrongAlg, err := signEncrypt0(issuer, encrypt0Protected(-65537, kid, statement, receipts[0].hashRaw), sealed[0].ek, sealed[0].ct, false)
	if err != nil {
		return err
	}
	if err := put("neg-alg.json", wrongAlg, second); err != nil {
		return err
	}
	detached, err := signEncrypt0(issuer, sealed[0].header, sealed[0].ek, nil, true)
	if err != nil {
		return err
	}
	if err := put("neg-detached.json", detached, second); err != nil {
		return err
	}
	return writeCompactFiles(dir, issuer, pub, seal, compact)
}

func kemStatementHash(recipient *v2Signer, kemPub, openingHash []byte) ([]byte, error) {
	payload := encodeMap([][2][]byte{
		{encodeInt(-71021), encodeText(thumbOf(recipient))},
		{encodeInt(-71022), encodeInt(0x0051)},
		{encodeInt(-71023), encodeBstr(kemPub)},
		{encodeInt(-71024), encodeText(v2DisputeID)},
		{encodeInt(-71025), encodeBstr(openingHash)},
		{encodeInt(-71026), encodeInt(int64(v2CreatedMs))},
		{encodeInt(-71027), encodeInt(int64(v2RetentionEnd))},
	})
	classic, err := signClassic(recipient.edPriv, recipient.edSPKI, payload, ctyKemKey)
	if err != nil {
		return nil, err
	}
	if _, _, err := signPQ(recipient.mlPriv, recipient.mlSPKI, payload, classic, ctyKemKey, algMLDSA87, [2]int64{algEd25519, algMLDSA87}, ""); err != nil {
		return nil, err
	}
	return sha256Sum(classic), nil
}

func buildSealedReceipts(issuer, holder *v2Signer, aud string) ([]builtReceipt, error) {
	policy := hex.EncodeToString(sha256Sum([]byte("cedulon-pq-v2 policy")))
	specs := []receiptSpec{
		{id: "a", payer: "cedulon-pq-v2 payer a", payee: "cedulon-pq-v2 payee", amount: "10", currency: "USD", x402: "rail-a", nonce: "cedulon-pq-v2-nonce-a", clear: []string{"amount", "payee"}},
		{id: "b", payer: "cedulon-pq-v2 payer b", payee: "cedulon-pq-v2 payee", amount: "20", currency: "USD", x402: "rail-b", nonce: "cedulon-pq-v2-nonce-b", clear: []string{"amount"}},
	}
	out := make([]builtReceipt, len(specs))
	for i, spec := range specs {
		built, err := buildOneReceipt(spec, policy, issuer, holder, aud)
		if err != nil {
			return nil, err
		}
		out[i] = built
	}
	return out, nil
}

type receiptSpec struct {
	id, payer, payee, amount, currency, x402, nonce string
	clear                                           []string
}

func buildOneReceipt(spec receiptSpec, policy string, issuer, holder *v2Signer, aud string) (builtReceipt, error) {
	values := map[string][]byte{
		"payer": encodeText(spec.payer), "payee": encodeText(spec.payee), "amount": encodeText(spec.amount),
		"currency": encodeText(spec.currency), "x402PaymentRef": encodeText(spec.x402),
	}
	labels := map[string]int64{
		"payer": -70001, "payee": -70002, "amount": -70003, "currency": -70004, "x402PaymentRef": -70008,
	}
	order := []string{"payer", "payee", "amount", "currency", "x402PaymentRef"}
	clear := map[string]bool{}
	for _, name := range spec.clear {
		clear[name] = true
	}
	var kvs [][2][]byte
	var digests [][]byte
	used := map[string]bool{}
	takeSalt := func(label string) ([]byte, error) {
		sum := sha256Sum([]byte(label))
		salt := append([]byte(nil), sum[:16]...)
		hexSalt := hex.EncodeToString(salt)
		if used[hexSalt] {
			return nil, fmt.Errorf("salt %s repeats", label)
		}
		used[hexSalt] = true
		return salt, nil
	}
	for _, name := range order {
		if clear[name] {
			kvs = append(kvs, [2][]byte{encodeInt(labels[name]), values[name]})
			continue
		}
		salt, err := takeSalt("cedulon-pq-v2 salt " + spec.id + " " + name)
		if err != nil {
			return builtReceipt{}, err
		}
		inner := encodeArray([][]byte{encodeBstr(salt), values[name], encodeInt(labels[name])})
		digests = append(digests, sha256Sum(encodeBstr(inner)))
	}
	for n := 0; n < decoyCount; n++ {
		salt, err := takeSalt(fmt.Sprintf("cedulon-pq-v2 decoy %s %d", spec.id, n))
		if err != nil {
			return builtReceipt{}, err
		}
		inner := encodeArray([][]byte{encodeBstr(salt)})
		digests = append(digests, sha256Sum(encodeBstr(inner)))
	}
	sort.Slice(digests, func(i, j int) bool { return bytes.Compare(digests[i], digests[j]) < 0 })
	digestItems := make([][]byte, len(digests))
	for i, d := range digests {
		digestItems[i] = encodeBstr(d)
	}
	kvs = append(kvs,
		[2][]byte{encodeInt(-70005), encodeText(policy)},
		[2][]byte{encodeInt(-70006), encodeNull()},
		[2][]byte{encodeInt(-70007), encodeBool(true)},
		[2][]byte{encodeInt(-70009), encodeInt(int64(v2CreatedMs))},
		[2][]byte{encodeInt(-70010), encodeText(spec.nonce)},
		[2][]byte{encodeInt(-70011), encodeNull()},
		[2][]byte{encodeInt(-70012), encodeText("settled")},
		[2][]byte{encodeInt(1), encodeText("cedulon:issuer:" + thumbOf(issuer))},
		[2][]byte{encodeInt(2), encodeText("cedulon:holder:" + thumbOf(holder))},
		[2][]byte{encodeInt(8), holderCoseKey(holder.edPub)},
		[2][]byte{{0xf8, redactedKeys}, encodeArray(digestItems)},
	)
	payload := encodeMap(kvs)
	issuedHeader := protectedHeaderCrit(algEd25519, kidOf(issuer.edSPKI), ctyBlindedReceipt, nil, nil, false, [][2][]byte{
		{encodeInt(16), encodeInt(293)},
		{encodeInt(170), encodeInt(-16)},
	})
	issued, err := signEd(issuer.edPriv, issuedHeader, payload)
	if err != nil {
		return builtReceipt{}, err
	}
	pq, _, err := signPQ(issuer.mlPriv, issuer.mlSPKI, payload, issued, ctyBlindedReceipt, algMLDSA87, [2]int64{algEd25519, algMLDSA87}, "")
	if err != nil {
		return builtReceipt{}, err
	}
	ctiSum := sha256Sum([]byte("cedulon-pq-v2 kbt cti " + spec.id))
	kbtPayload := encodeMap([][2][]byte{
		{encodeInt(3), encodeText(aud)},
		{encodeInt(7), encodeBstr(append([]byte(nil), ctiSum[:16]...))},
	})
	kbtHeader := protectedHeaderCrit(algEd25519, kidOf(holder.edSPKI), ctyKBT, nil, nil, false, [][2][]byte{
		{encodeInt(16), encodeInt(294)},
		{encodeInt(13), issued},
	})
	presentation, err := signEd(holder.edPriv, kbtHeader, kbtPayload)
	if err != nil {
		return builtReceipt{}, err
	}
	plain, err := encodeSealedPlaintext(presentation, pq)
	if err != nil {
		return builtReceipt{}, err
	}
	sum := sha256Sum(issued)
	return builtReceipt{
		hash: hex.EncodeToString(sum), hashRaw: sum, plaintext: plain, names: append([]string(nil), spec.clear...),
	}, nil
}

func holderCoseKey(raw ed25519.PublicKey) []byte {
	key := encodeMap([][2][]byte{
		{encodeInt(1), encodeInt(1)},
		{encodeInt(-1), encodeInt(6)},
		{encodeInt(-2), encodeBstr(raw)},
	})
	return encodeMap([][2][]byte{{encodeInt(1), key}})
}

func signEd(priv ed25519.PrivateKey, header, payload []byte) ([]byte, error) {
	sig := ed25519.Sign(priv, sigStructure(header, payload))
	if len(sig) != edSigLen {
		return nil, errors.New("ed25519 signature length")
	}
	return encodeSign1(header, payload, sig), nil
}

func cborHeadLen(n int) int {
	switch {
	case n < 24:
		return 1
	case n < 0x100:
		return 2
	case n < 0x10000:
		return 3
	case uint64(n) < 0x100000000:
		return 5
	default:
		return 9
	}
}

func sealedPadLen(unpadded int) (int, error) {
	missing := (sealedPadBlock - (unpadded % sealedPadBlock)) % sealedPadBlock
	for _, room := range []int{missing, missing + sealedPadBlock} {
		for _, head := range []int{1, 2, 3} {
			pad := room - head
			if pad >= 0 && cborHeadLen(pad) == head {
				return pad, nil
			}
		}
	}
	return 0, fmt.Errorf("no pad for %d octets", unpadded)
}

func encodeSealedPlaintext(presentation, pq []byte) ([]byte, error) {
	unpadded := 1 + 5 + 1 + cborHeadLen(len(presentation)) + len(presentation) + cborHeadLen(len(pq)) + len(pq) + 5
	pad, err := sealedPadLen(unpadded)
	if err != nil {
		return nil, err
	}
	total := unpadded + cborHeadLen(pad) + pad
	if total > sealedPlainMax {
		return nil, fmt.Errorf("padded plaintext is %d octets", total)
	}
	out := encodeMap([][2][]byte{
		{encodeInt(-71011), encodeArray([][]byte{encodeBstr(presentation), encodeBstr(pq)})},
		{encodeInt(-71012), encodeBstr(make([]byte, pad))},
	})
	if len(out) != total || total%sealedPadBlock != 0 {
		return nil, fmt.Errorf("padded plaintext is %d octets, computed %d", len(out), total)
	}
	return out, nil
}

// sealedArraySize is the padded length of a plaintext whose presentation
// array holds these elements, each stored as a bstr. It is computed before
// the map is written. Over sealedPlainMax the encoder refuses it.
func sealedArraySize(elements [][]byte) (int, error) {
	unpadded := 1 + 5 + 1 + 5
	for _, el := range elements {
		unpadded += len(encodeBstr(el))
	}
	pad, err := sealedPadLen(unpadded)
	if err != nil {
		return 0, err
	}
	return unpadded + cborHeadLen(pad) + pad, nil
}

func encodeSealedArray(elements [][]byte) ([]byte, error) {
	total, err := sealedArraySize(elements)
	if err != nil {
		return nil, err
	}
	if total > sealedPlainMax {
		return nil, fmt.Errorf("padded plaintext is %d octets", total)
	}
	encoded := make([][]byte, len(elements))
	unpadded := 1 + 5 + 1 + 5
	for i, el := range elements {
		encoded[i] = encodeBstr(el)
		unpadded += len(encoded[i])
	}
	pad, err := sealedPadLen(unpadded)
	if err != nil {
		return nil, err
	}
	out := encodeMap([][2][]byte{
		{encodeInt(-71011), encodeArray(encoded)},
		{encodeInt(-71012), encodeBstr(make([]byte, pad))},
	})
	if len(out) != total || total%sealedPadBlock != 0 {
		return nil, fmt.Errorf("padded plaintext is %d octets, computed %d", len(out), total)
	}
	return out, nil
}

type compactReceipt struct {
	hash     string
	hashRaw  []byte
	kbt      []byte
	issuerPq []byte
	holderPq []byte
	names    []string
}

// buildCompactReceipt is one receipt that names claim -71101. The holder
// half is the holder's ML-DSA-87 signature over the KBT, and aud is the
// audience the sealed opener checks, the recipient's thumbprint.
func buildCompactReceipt(issuer, holder *v2Signer, aud string) (compactReceipt, error) {
	cnf := encodeMap([][2][]byte{{encodeInt(1), edCoseKey(holder.edPub)}})
	object, err := buildHolderPresentation(holder, holderCredential{
		ed: issuer, ml: issuer, cty: ctyBlindedReceipt,
		cnf: cnf, pqCnf: akpCoseKey(holder.mlSPKI), holderPq: "receipt", aud: aud,
	})
	if err != nil {
		return compactReceipt{}, err
	}
	receipt, ok := object["receipt"].(map[string]any)
	if !ok {
		return compactReceipt{}, errors.New("holder presentation")
	}
	kbtHex, _ := receipt["coseHex"].(string)
	holderHex, _ := receipt["holderPqCoseHex"].(string)
	issuerHex, _ := object["pqCoseHex"].(string)
	kbt, err := hex.DecodeString(kbtHex)
	if err != nil {
		return compactReceipt{}, err
	}
	holderPq, err := hex.DecodeString(holderHex)
	if err != nil {
		return compactReceipt{}, err
	}
	issuerPq, err := hex.DecodeString(issuerHex)
	if err != nil {
		return compactReceipt{}, err
	}
	classified := classifyBlinded(kbt)
	if classified.kind != "presentation" || len(classified.issued) == 0 {
		return compactReceipt{}, errors.New("holder presentation")
	}
	sum := sha256Sum(classified.issued)
	names := append([]string(nil), holderRevealed...)
	sort.Strings(names)
	return compactReceipt{
		hash: hex.EncodeToString(sum), hashRaw: sum, kbt: kbt, issuerPq: issuerPq, holderPq: holderPq, names: names,
	}, nil
}

// detachIssuerHalf is the issuer ML-DSA-87 half with its payload replaced by
// the CBOR simple null. The protected header and the signature stay.
func detachIssuerHalf(pq []byte) ([]byte, error) {
	opened, err := openSign1(pq)
	if err != nil {
		return nil, err
	}
	if len(opened.payload) == 0 || len(opened.signature) == 0 {
		return nil, errors.New("issuer half")
	}
	return encodeArray([][]byte{
		encodeBstr(opened.protected),
		{0xa0},
		encodeNull(),
		encodeBstr(opened.signature),
	}), nil
}

// issuerHalfWithPayload is the issuer half with payload stored in place of
// the claims. A few octets keep the plaintext under the size limit; the
// opener refuses it because the stored payload is not null.
func issuerHalfWithPayload(pq, payload []byte) ([]byte, error) {
	opened, err := openSign1(pq)
	if err != nil {
		return nil, err
	}
	return encodeArray([][]byte{
		encodeBstr(opened.protected),
		{0xa0},
		encodeBstr(payload),
		encodeBstr(opened.signature),
	}), nil
}

type compactPlain struct {
	name  string
	plain []byte
}

type compactSeal struct {
	evidence   map[string]any
	caller     map[string]any
	kid        string
	statement  []byte
	receipt    []byte
	recordHash []byte
	files      []compactPlain
}

func prepareCompactSeal(issuer, holder, recipient *v2Signer, kemPub []byte) (compactSeal, error) {
	built, err := buildCompactReceipt(issuer, holder, thumbOf(recipient))
	if err != nil {
		return compactSeal{}, err
	}
	row := claimRow{hash: built.hash, names: append([]string(nil), built.names...)}
	hashes := []string{built.hash}
	opening := openingClaims{
		disputeID: v2DisputeID, receiptHashes: hashes, opener: thumbOf(issuer),
		parties: []string{thumbOf(recipient)}, rows: []claimRow{row}, checks: []string{"manifest-terms"},
	}
	openingCose, err := signClassic(issuer.edPriv, issuer.edSPKI, openingPayload(opening), ctyDisputeOpening)
	if err != nil {
		return compactSeal{}, err
	}
	openingObj, err := classicObject(openingJSON(opening), openingCose, issuer, false)
	if err != nil {
		return compactSeal{}, err
	}
	disclosure := disclosureClaims{
		disputeID: v2DisputeID, recipient: thumbOf(recipient), receiptHashes: hashes, rows: []claimRow{row},
		createdMs: v2CreatedMs, retentionUntilMs: v2RetentionEnd,
		openingHash: hex.EncodeToString(sha256Sum(openingCose)),
	}
	recordObj, classic, err := signedRecord(disclosurePayload(disclosure), disclosureJSON(disclosure), issuer, issuer, ctyDisclosureRecord)
	if err != nil {
		return compactSeal{}, err
	}
	statement, err := kemStatementHash(recipient, kemPub, sha256Sum(openingCose))
	if err != nil {
		return compactSeal{}, err
	}
	detached, err := detachIssuerHalf(built.issuerPq)
	if err != nil {
		return compactSeal{}, err
	}
	changed := append([]byte(nil), built.holderPq...)
	changed[len(changed)-1] ^= 0x01
	carried, err := issuerHalfWithPayload(built.issuerPq, []byte{0x01, 0x02, 0x03})
	if err != nil {
		return compactSeal{}, err
	}
	positive, err := encodeSealedArray([][]byte{built.kbt, detached, built.holderPq})
	if err != nil {
		return compactSeal{}, err
	}
	missing, err := encodeSealedArray([][]byte{built.kbt, built.issuerPq})
	if err != nil {
		return compactSeal{}, err
	}
	bad, err := encodeSealedArray([][]byte{built.kbt, detached, changed})
	if err != nil {
		return compactSeal{}, err
	}
	withPayload, err := encodeSealedArray([][]byte{built.kbt, carried, built.holderPq})
	if err != nil {
		return compactSeal{}, err
	}
	return compactSeal{
		evidence: map[string]any{"record": recordObj, "opening": openingObj},
		caller: map[string]any{
			"recordPolicy": policyRef("issuer"), "receiptPolicy": policyRef("issuer"),
			"kemStatementHash": hex.EncodeToString(statement), "recipientSeed": v2KemRecipientLabel,
			"roots": map[string]any{
				"issuer": []string{"issuer"}, "payee": []string{"recipient"}, "arbiter": []string{},
			},
			"heldReceiptHashes": hashes,
		},
		kid: thumbOf(recipient), statement: statement, receipt: built.hashRaw, recordHash: sha256Sum(classic),
		files: []compactPlain{
			{"positive-holder.json", positive},
			{"neg-holder-missing.json", missing},
			{"neg-holder-changed.json", bad},
			{"neg-issuer-payload.json", withPayload},
		},
	}, nil
}

func writeCompactFiles(dir string, issuer *v2Signer, pub hpke.PublicKey, seal sealedEncap, prepared compactSeal) error {
	for _, file := range prepared.files {
		sealed, err := sealOne(issuer, pub, seal, prepared.kid, prepared.statement, prepared.receipt, prepared.recordHash, file.plain)
		if err != nil {
			return err
		}
		ev := copyMap(prepared.evidence)
		ev["sealed"] = []any{sealed.object}
		if err := writeVector(dir, file.name, "sealed", sealedRow.verify, ev, prepared.caller); err != nil {
			return err
		}
	}
	return nil
}

func encrypt0Protected(alg int64, kid string, statement, receipt []byte) []byte {
	return encodeMap([][2][]byte{
		{encodeInt(1), encodeInt(alg)},
		{encodeInt(4), encodeBstr([]byte(kid))},
		{encodeInt(-71001), encodeBstr(statement)},
		{encodeInt(-71002), encodeBstr(receipt)},
	})
}

func encStructure(protected, external []byte) []byte {
	return encodeArray([][]byte{encodeText("Encrypt0"), encodeBstr(protected), encodeBstr(external)})
}

func assembleEncrypt0(protected, ek, ct []byte, detached bool) []byte {
	cipher := encodeBstr(ct)
	if detached {
		cipher = encodeNull()
	}
	return encodeArray([][]byte{
		encodeBstr(protected),
		encodeMap([][2][]byte{{encodeInt(-4), encodeBstr(ek)}}),
		cipher,
	})
}

func signEncrypt0(issuer *v2Signer, header, ek, ct []byte, detached bool) (map[string]any, error) {
	raw := assembleEncrypt0(header, ek, ct, detached)
	if len(raw) > maxString {
		return nil, fmt.Errorf("COSE_Encrypt0 is %d octets", len(raw))
	}
	classic, err := signClassic(issuer.edPriv, issuer.edSPKI, raw, ctySealedDisclosure)
	if err != nil {
		return nil, err
	}
	pq, _, err := signPQ(issuer.mlPriv, issuer.mlSPKI, raw, classic, ctySealedDisclosure, algMLDSA87, [2]int64{algEd25519, algMLDSA87}, "")
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"hybrid": 1, "receipt": map[string]any{"coseHex": hex.EncodeToString(classic)}, "pqCoseHex": hex.EncodeToString(pq),
	}, nil
}

func sealOne(issuer *v2Signer, pub hpke.PublicKey, seal sealedEncap, kid string, statement, receipt, external, plaintext []byte) (sealParts, error) {
	header := encrypt0Protected(sealedAlg, kid, statement, receipt)
	ek, ct, err := seal(pub, encStructure(header, external), plaintext)
	if err != nil {
		return sealParts{}, err
	}
	ek = append([]byte(nil), ek...)
	ct = append([]byte(nil), ct...)
	obj, err := signEncrypt0(issuer, header, ek, ct, false)
	if err != nil {
		return sealParts{}, err
	}
	return sealParts{object: obj, header: header, ek: ek, ct: ct}, nil
}

type sealedPlain struct {
	hash string
	hex  string
}

type sealedOutcome struct {
	ref        *refusal
	plaintexts []sealedPlain
}

func sealedCmd(args []string) int {
	fs := flag.NewFlagSet("sealed", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	file := fs.String("case", "", "v2 vector file")
	pins := fs.String("pins", "", "v2 pins directory")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *file == "" || *pins == "" {
		fmt.Fprintf(os.Stderr, "usage: pq-interop sealed -case <v2 vector file> -pins <v2 pins directory>\n")
		return 2
	}
	out, err := openSealedFile(*file, *pins)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq-interop: %s\n", err.Error())
		return 2
	}
	if out.ref != nil {
		raw, err := json.Marshal(map[string]string{"verdict": "refused", "code": out.ref.code})
		if err != nil {
			return fail(err)
		}
		fmt.Println(string(raw))
		fmt.Fprintf(os.Stderr, "pq-interop: %s: %s\n", out.ref.code, out.ref.detail)
		return 1
	}
	type plainJSON struct {
		ReceiptHash  string `json:"receiptHash"`
		PlaintextHex string `json:"plaintextHex"`
	}
	body := struct {
		Plaintexts []plainJSON `json:"plaintexts"`
		Verdict    string      `json:"verdict"`
	}{Verdict: "opened", Plaintexts: make([]plainJSON, len(out.plaintexts))}
	for i, p := range out.plaintexts {
		body.Plaintexts[i] = plainJSON{ReceiptHash: p.hash, PlaintextHex: p.hex}
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return fail(err)
	}
	fmt.Println(string(raw))
	return 0
}

func checkSealedFile(path, pinsDir string) (v2Check, error) {
	out, err := openSealedFile(path, pinsDir)
	if err != nil {
		return v2Check{}, err
	}
	got := v2Check{file: filepath.Base(path)}
	if out.ref != nil {
		got.code, got.detail = out.ref.code, out.ref.detail
		return got, nil
	}
	got.opened = true
	return got, nil
}

func openSealedFile(filePath, pinsDir string) (*sealedOutcome, error) {
	if info, err := os.Stat(pinsDir); err != nil || !info.IsDir() {
		return nil, unusable("-pins %s is not a directory", pinsDir)
	}
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return nil, unusable("%s", err.Error())
	}
	evidence, caller, err := readRecordVector(raw, "sealed", sealedRow)
	if err != nil {
		return nil, err
	}
	pins := pinReader{dir: pinsDir, read: map[string]*pinPair{}, texts: map[string]pinsJSON{}}
	recordPolicy, err := pins.policy(caller, "recordPolicy")
	if err != nil {
		return nil, err
	}
	receiptPolicy, err := pins.policy(caller, "receiptPolicy")
	if err != nil {
		return nil, err
	}
	rootsVal, _ := caller.get("roots")
	var lists [3][]string
	for i, name := range []string{"issuer", "payee", "arbiter"} {
		lists[i], err = pins.roots(rootsVal.obj, name)
		if err != nil {
			return nil, unusable("input.caller.roots.%s", strings.TrimPrefix(err.Error(), "input.caller."))
		}
	}
	held, _ := caller.get("heldReceiptHashes")
	rec, _ := evidence.get("record")
	opening, _ := evidence.get("opening")
	facts, ref := verifyDisclosureVector(rec, evidence.has("record"), opening, evidence.has("opening"), recordPolicy, lists, held, ctyDisclosureRecord)
	if ref != nil {
		return &sealedOutcome{ref: ref}, nil
	}
	statement, ref, err := callerStatement(caller)
	if err != nil || ref != nil {
		return &sealedOutcome{ref: ref}, err
	}
	seedLabel, ok := caller.get("recipientSeed")
	if !ok || seedLabel.kind != jsStr || !knownV2Seed(seedLabel.s) {
		return nil, unusable("input.caller.recipientSeed")
	}
	priv, err := hpke.MLKEM1024P384().NewPrivateKey(seed(seedLabel.s))
	if err != nil {
		return nil, err
	}
	sealedVal, ok := evidence.get("sealed")
	if !ok || sealedVal.kind != jsArr {
		return &sealedOutcome{ref: refuse("disclosure-encoding", "sealed")}, nil
	}
	if len(sealedVal.arr) == 0 {
		return &sealedOutcome{ref: refuse("disclosure-receipt-set", "sealed")}, nil
	}
	type opened struct {
		enc encrypt0Parsed
	}
	parsed := make([]opened, len(sealedVal.arr))
	for i, item := range sealedVal.arr {
		if item.kind != jsObj {
			return &sealedOutcome{ref: refuse("disclosure-encoding", "sealed")}, nil
		}
		payload, ref := verifySealedObject(item.obj, facts.pair)
		if ref != nil {
			return &sealedOutcome{ref: ref}, nil
		}
		enc, ref := parseSealedEncrypt0(payload)
		if ref != nil {
			return &sealedOutcome{ref: ref}, nil
		}
		parsed[i] = opened{enc: enc}
	}
	counts := map[string]int{}
	for _, one := range parsed {
		counts[hex.EncodeToString(one.enc.receipt)]++
	}
	plains := make([]sealedPlain, 0, len(parsed))
	for _, one := range parsed {
		hash := hex.EncodeToString(one.enc.receipt)
		switch {
		case one.enc.kid != facts.recipient:
			return &sealedOutcome{ref: refuse("disclosure-kid", "kid")}, nil
		case !bytes.Equal(one.enc.statement, statement):
			return &sealedOutcome{ref: refuse("disclosure-statement-hash", "kemStatementHash")}, nil
		case !contains(facts.receiptHashes, hash) || counts[hash] != 1:
			return &sealedOutcome{ref: refuse("disclosure-receipt-set", "receiptHash")}, nil
		}
		pt, err := openSealedHPKE(priv, one.enc, facts.recordHash)
		if err != nil {
			return &sealedOutcome{ref: refuse("disclosure-open-failed", "hpke")}, nil
		}
		if ref := checkOpenedPlaintext(pt, receiptPolicy, facts.recipient); ref != nil {
			return &sealedOutcome{ref: ref}, nil
		}
		plains = append(plains, sealedPlain{hash: hash, hex: hex.EncodeToString(pt)})
	}
	for _, hash := range facts.receiptHashes {
		if counts[hash] != 1 {
			return &sealedOutcome{ref: refuse("disclosure-receipt-set", "receiptHash")}, nil
		}
	}
	return &sealedOutcome{plaintexts: plains}, nil
}

func knownV2Seed(label string) bool {
	if label == v2KemRecipientLabel || label == v2KemEphemeralLabel {
		return true
	}
	for _, name := range v2Signers {
		if label == v2EdLabel(name) || label == v2MLLabel(name) {
			return true
		}
	}
	return false
}

func callerStatement(caller *jsonObject) ([]byte, *refusal, error) {
	v, ok := caller.get("kemStatementHash")
	if !ok || v.kind != jsStr || !hashText.MatchString(v.s) {
		return nil, refuse("disclosure-statement-hash", "kemStatementHash"), nil
	}
	raw, err := hex.DecodeString(v.s)
	if err != nil || len(raw) != 32 {
		return nil, refuse("disclosure-statement-hash", "kemStatementHash"), nil
	}
	return raw, nil, nil
}

func verifySealedObject(obj *jsonObject, pair *pinPair) ([]byte, *refusal) {
	if err := checkWrapper(obj, "receipt"); err != nil {
		if err.Error() == "pq-absent" {
			return nil, refuse("pq-signature-missing", "pq-absent")
		}
		return nil, refuse("disclosure-envelope-unsigned", err.Error())
	}
	receipt, _ := obj.get("receipt")
	cose, ok := receipt.obj.get("coseHex")
	if !ok || cose.kind != jsStr || cose.s == "" {
		return nil, refuse("disclosure-envelope-unsigned", "coseHex")
	}
	pq, _ := obj.get("pqCoseHex")
	if _, ref := verifyRecordEnvelope(cose.s, pq.s, ctySealedDisclosure, []*pinPair{pair}, nil); ref != nil {
		if ref.code == "pq-signature-missing" {
			return nil, ref
		}
		return nil, refuse("disclosure-envelope-unsigned", ref.detail)
	}
	_, payload, err := readRecordPayload(cose.s, ctySealedDisclosure)
	if err != nil {
		return nil, refuse("disclosure-envelope-unsigned", err.Error())
	}
	return append([]byte(nil), payload...), nil
}

type encrypt0Parsed struct {
	protected []byte
	kid       string
	statement []byte
	receipt   []byte
	ek        []byte
	ct        []byte
}

func parseSealedEncrypt0(raw []byte) (encrypt0Parsed, *refusal) {
	v, err := decodeCbor(raw)
	if err != nil {
		return encrypt0Parsed{}, refuse("disclosure-encoding", err.Error())
	}
	if v.kind != kindArr || len(v.arr) != 3 {
		return encrypt0Parsed{}, refuse("disclosure-encoding", "array")
	}
	prot, unprot, ct := v.arr[0], v.arr[1], v.arr[2]
	if prot.kind != kindBstr {
		return encrypt0Parsed{}, refuse("disclosure-encoding", "protected")
	}
	if unprot.kind != kindMap {
		return encrypt0Parsed{}, refuse("disclosure-encoding", "unprotected")
	}
	if ct.kind == kindNull {
		return encrypt0Parsed{}, refuse("disclosure-encoding", "ciphertext")
	}
	if ct.kind != kindBstr {
		return encrypt0Parsed{}, refuse("disclosure-encoding", "ciphertext")
	}
	if len(ct.bstr) > sealedCipherMax {
		return encrypt0Parsed{}, refuse("disclosure-too-large", "ciphertext")
	}
	var header cborVal
	if len(prot.bstr) == 0 {
		header = cborVal{kind: kindMap}
	} else {
		header, err = decodeCbor(prot.bstr)
		if err != nil || header.kind != kindMap {
			return encrypt0Parsed{}, refuse("disclosure-encoding", "protected")
		}
	}
	kid, ok := mapInt(header, 4)
	if !ok {
		return encrypt0Parsed{}, refuse("disclosure-kid", "kid")
	}
	if kid.kind != kindBstr || len(kid.bstr) == 0 || !utf8.Valid(kid.bstr) {
		return encrypt0Parsed{}, refuse("disclosure-kid", "kid")
	}
	statement, ok := mapInt(header, -71001)
	if !ok || statement.kind != kindBstr || len(statement.bstr) != 32 {
		return encrypt0Parsed{}, refuse("disclosure-statement-hash", "kemStatementHash")
	}
	receipt, ok := mapInt(header, -71002)
	if !ok || receipt.kind != kindBstr || len(receipt.bstr) != 32 {
		return encrypt0Parsed{}, refuse("disclosure-receipt-set", "receiptHash")
	}
	ek, ok := mapInt(unprot, -4)
	if !ok || ek.kind != kindBstr || len(ek.bstr) != ekLength {
		return encrypt0Parsed{}, refuse("disclosure-ek", "ek")
	}
	for _, p := range header.pairs {
		if p.key.kind != kindUint && p.key.kind != kindNint {
			return encrypt0Parsed{}, refuse("disclosure-header", "label")
		}
		switch p.key.asInt() {
		case 1, 4, -71001, -71002:
		default:
			return encrypt0Parsed{}, refuse("disclosure-header", "label")
		}
	}
	for _, p := range unprot.pairs {
		if p.key.kind != kindUint && p.key.kind != kindNint || p.key.asInt() != -4 {
			return encrypt0Parsed{}, refuse("disclosure-header", "label")
		}
	}
	alg, ok := mapInt(header, 1)
	if !ok || (alg.kind != kindUint && alg.kind != kindNint) {
		return encrypt0Parsed{}, refuse("disclosure-header", "alg")
	}
	if alg.asInt() != sealedAlg {
		return encrypt0Parsed{}, refuse("disclosure-alg", "alg")
	}
	return encrypt0Parsed{
		protected: append([]byte(nil), prot.bstr...),
		kid:       string(kid.bstr),
		statement: append([]byte(nil), statement.bstr...),
		receipt:   append([]byte(nil), receipt.bstr...),
		ek:        append([]byte(nil), ek.bstr...),
		ct:        append([]byte(nil), ct.bstr...),
	}, nil
}

func openSealedHPKE(priv hpke.PrivateKey, enc encrypt0Parsed, recordHash []byte) ([]byte, error) {
	recip, err := hpke.NewRecipient(enc.ek, priv, hpke.HKDFSHA384(), hpke.AES256GCM(), nil)
	if err != nil {
		return nil, err
	}
	return recip.Open(encStructure(enc.protected, recordHash), enc.ct)
}

// checkOpenedPlaintext is the reference's check after HPKE. A compact triple
// is rebuilt from the presentation's kcwt and both halves are verified, then
// the holder half under the key claim -71101 names. A two-element plaintext
// whose receipt names that claim is pq-signature-missing. Any other plaintext
// is returned as it was opened.
func checkOpenedPlaintext(pt []byte, policy []*pinPair, aud string) *refusal {
	top, err := decodeCbor(pt)
	if err != nil || top.kind != kindMap {
		return nil
	}
	arr, ok := mapInt(top, -71011)
	if !ok || arr.kind != kindArr {
		return nil
	}
	switch len(arr.arr) {
	case 3:
		return checkCompactTriple(arr.arr, policy, aud)
	case 2:
		if arr.arr[0].kind == kindBstr && arr.arr[1].kind == kindBstr && presentationNamesHolderPq(arr.arr[0].bstr) {
			return verifySealedHolder(arr.arr[0].bstr, arr.arr[1].bstr, nil, policy, aud)
		}
		return nil
	default:
		return nil
	}
}

func checkCompactTriple(elems []cborVal, policy []*pinPair, aud string) *refusal {
	if elems[0].kind != kindBstr || elems[1].kind != kindBstr || elems[2].kind != kindBstr {
		return refuse("disclosure-encoding", "detached")
	}
	if len(elems[2].bstr) == 0 {
		return refuse("pq-signature-missing", "pq-absent")
	}
	rebuilt, ok := rebuildIssuerHalf(elems[0].bstr, elems[1].bstr)
	if !ok {
		return refuse("disclosure-encoding", "detached")
	}
	return verifySealedHolder(elems[0].bstr, rebuilt, elems[2].bstr, policy, aud)
}

// presentationNamesHolderPq is true when the presentation's issued payload,
// inside kcwt, names claim -71101.
func presentationNamesHolderPq(presentation []byte) bool {
	payload, ok := kcwtPayload(presentation)
	if !ok {
		return false
	}
	claims, err := decodeCborSimple(payload)
	if err != nil || claims.kind != kindMap {
		return false
	}
	_, ok = mapInt(claims, holderPqCnfLbl)
	return ok
}

func kcwtPayload(presentation []byte) ([]byte, bool) {
	opened, err := openSign1(presentation)
	if err != nil {
		return nil, false
	}
	kcwt, ok := mapInt(opened.header, 13)
	if !ok || kcwt.kind != kindArr || len(kcwt.arr) != 4 {
		return nil, false
	}
	payload := kcwt.arr[2]
	if payload.kind != kindBstr || len(payload.bstr) == 0 {
		return nil, false
	}
	return append([]byte(nil), payload.bstr...), true
}

// rebuildIssuerHalf is the issuer half with the payload the presentation's
// kcwt holds, in place of the stored null.
func rebuildIssuerHalf(presentation, detached []byte) ([]byte, bool) {
	top, err := decodeCbor(detached)
	if err != nil || top.kind != kindArr || len(top.arr) != 4 {
		return nil, false
	}
	protected, unprotected, payload, signature := top.arr[0], top.arr[1], top.arr[2], top.arr[3]
	if protected.kind != kindBstr || unprotected.kind != kindMap || len(unprotected.pairs) != 0 {
		return nil, false
	}
	if payload.kind != kindNull || signature.kind != kindBstr || len(signature.bstr) == 0 {
		return nil, false
	}
	issued, ok := kcwtPayload(presentation)
	if !ok {
		return nil, false
	}
	return encodeSign1(protected.bstr, issued, signature.bstr), true
}

// verifySealedHolder is verifyHolderVector on the presentation, the issuer
// half, and the holder half when one was stored. A nil holder half is the
// two-element plaintext.
func verifySealedHolder(presentation, pq, holder []byte, policy []*pinPair, aud string) *refusal {
	receipt := map[string]any{"encoding": "cose", "coseHex": hex.EncodeToString(presentation)}
	if holder != nil {
		receipt["holderPqCoseHex"] = hex.EncodeToString(holder)
	}
	raw, err := json.Marshal(map[string]any{
		"hybrid": 1, "pqCoseHex": hex.EncodeToString(pq), "receipt": receipt,
	})
	if err != nil {
		return refuse("disclosure-encoding", "detached")
	}
	presented, err := parseJSON(raw)
	if err != nil {
		return refuse("disclosure-encoding", "detached")
	}
	return verifyHolderVector(presented, true, policy, jsVal{kind: jsStr, s: aud}, ctyBlindedReceipt)
}
