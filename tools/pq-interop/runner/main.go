package runner

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"crypto/mldsa"
	"crypto/x509"
)

const (
	seedEd   = "cedulon-pq-v1 ed25519 seed"
	seed87   = "cedulon-pq-v1 ml-dsa-87 seed"
	seed65   = "cedulon-pq-v1 ml-dsa-65 seed"
	seed44   = "cedulon-pq-v1 ml-dsa-44 seed"
	contextV = "cedulon-pq-v1-context"
)

func seed(label string) []byte {
	sum := sha256.Sum256([]byte(label))
	return sum[:]
}

type receiptClaims struct {
	Payer           string  `json:"payer"`
	Payee           string  `json:"payee"`
	Amount          string  `json:"amount"`
	Currency        string  `json:"currency"`
	PolicyHash      string  `json:"policyHash"`
	ManifestHash    *string `json:"manifestHash"`
	NoManifest      bool    `json:"noManifest"`
	X402PaymentRef  string  `json:"x402PaymentRef"`
	TimestampMs     int64   `json:"timestampMs"`
	Nonce           string  `json:"nonce"`
	PrevReceiptHash *string `json:"prevReceiptHash"`
	Outcome         string  `json:"outcome"`
}

type receiptJSON struct {
	Claims       receiptClaims `json:"claims"`
	Signature    string        `json:"signature"`
	PublicKeyPem string        `json:"publicKeyPem"`
	Encoding     string        `json:"encoding"`
	CoseHex      string        `json:"coseHex"`
}

// hybridVersion accepts the JSON number 1 and 1.0. Node parses both as 1.
type hybridVersion int

func (v *hybridVersion) UnmarshalJSON(raw []byte) error {
	var n float64
	if err := json.Unmarshal(raw, &n); err != nil || n != 1 {
		return errors.New("wrapper-version")
	}
	*v = 1
	return nil
}

type hybridJSON struct {
	Hybrid    hybridVersion `json:"hybrid"`
	Receipt   receiptJSON   `json:"receipt"`
	PqCoseHex string        `json:"pqCoseHex"`
}

type pinsJSON struct {
	Ed25519SpkiPem string `json:"ed25519SpkiPem"`
	MlDsa87SpkiPem string `json:"mlDsa87SpkiPem"`
}

type negativeJSON struct {
	Name            string     `json:"name"`
	Expected        expected   `json:"expected"`
	Pins            pinsJSON   `json:"pins"`
	Evidence        hybridJSON `json:"evidence"`
	SigStructureHex string     `json:"sigStructureHex"`
}

type expected struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

type probeJSON struct {
	MessageHex   string `json:"messageHex"`
	SignatureHex string `json:"signatureHex"`
	SpkiDerHex   string `json:"spkiDerHex"`
}

func fixedClaims() receiptClaims {
	return receiptClaims{
		Payer:           "payer-go-pq-v1",
		Payee:           "payee-go-pq-v1",
		Amount:          "1",
		Currency:        "USD",
		PolicyHash:      strings.Repeat("ab", 32),
		ManifestHash:    nil,
		NoManifest:      true,
		X402PaymentRef:  "rail-go-pq-v1",
		TimestampMs:     1700000000000,
		Nonce:           "pq-v1-nonce-016b",
		PrevReceiptHash: nil,
		Outcome:         "settled",
	}
}

func receiptPayload(c receiptClaims) []byte {
	return encodeMap([][2][]byte{
		{encodeInt(-70001), encodeText(c.Payer)},
		{encodeInt(-70002), encodeText(c.Payee)},
		{encodeInt(-70003), encodeText(c.Amount)},
		{encodeInt(-70004), encodeText(c.Currency)},
		{encodeInt(-70005), encodeText(c.PolicyHash)},
		{encodeInt(-70006), encodeNull()},
		{encodeInt(-70007), encodeBool(c.NoManifest)},
		{encodeInt(-70008), encodeText(c.X402PaymentRef)},
		{encodeInt(-70009), encodeInt(c.TimestampMs)},
		{encodeInt(-70010), encodeText(c.Nonce)},
		{encodeInt(-70011), encodeNull()},
		{encodeInt(-70012), encodeText(c.Outcome)},
	})
}

func checkpointPayload() []byte {
	return encodeMap([][2][]byte{
		{encodeInt(-70101), encodeInt(1)},
		{encodeInt(-70102), encodeInt(1)},
		{encodeInt(-70103), encodeInt(2)},
		{encodeInt(-70104), encodeInt(0)},
		{encodeInt(-70105), encodeNull()},
		{encodeInt(-70106), encodeMap(nil)},
		{encodeInt(-70107), encodeNull()},
	})
}

func signClassic(priv ed25519.PrivateKey, spki, payload []byte, contentType string) ([]byte, error) {
	header := protectedHeader(algEd25519, kidOf(spki), contentType, nil)
	sig := ed25519.Sign(priv, sigStructure(header, payload))
	if len(sig) != edSigLen {
		return nil, errors.New("ed25519 signature length")
	}
	return encodeSign1(header, payload, sig), nil
}

func signPQ(priv *mldsa.PrivateKey, spki, payload, classic []byte, contentType string, alg int64, algs [2]int64, context string) ([]byte, []byte, error) {
	digest := sha384(classic)
	header := protectedHeader(alg, kidOf(spki), contentType, pairValue(algs, digest))
	tbs := sigStructure(header, payload)
	sig, err := signMLDSA(priv, tbs, context)
	if err != nil {
		return nil, nil, err
	}
	return encodeSign1(header, payload, sig), tbs, nil
}

func signPQDigest(priv *mldsa.PrivateKey, spki, payload []byte, contentType string, digest []byte) ([]byte, []byte, error) {
	header := protectedHeader(algMLDSA87, kidOf(spki), contentType, pairValue([2]int64{algEd25519, algMLDSA87}, digest))
	tbs := sigStructure(header, payload)
	sig, err := signMLDSA(priv, tbs, "")
	if err != nil {
		return nil, nil, err
	}
	return encodeSign1(header, payload, sig), tbs, nil
}

// Main runs the tool on args, the command line without the program name, and
// returns its exit status. slh is the SLH-DSA verification of
// `verify -record checkpoint-slh` (step S9); nil, as the standard-library
// runner passes it, leaves that step unchecked (exit status 3).
func Main(args []string, slh SlhVerifier) int {
	slhVerify = slh
	if len(args) < 1 {
		usage()
		return 2
	}
	switch args[0] {
	case "generate":
		return generate(args[1:])
	case "verify":
		return verifyCmd(args[1:])
	case "checksum":
		return checksumCmd(args[1:])
	case "dispute":
		return disputeCmd(args[1:])
	case "sealed":
		return sealedCmd(args[1:])
	default:
		usage()
		return 2
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, "usage: pq-interop generate|verify|checksum|dispute|sealed\nverify -receipt file -pins file -role receipt|checkpoint [-vector]\ndispute -case file -pins dir\nsealed -case file -pins dir\n")
}

func generate(args []string) int {
	fs := flag.NewFlagSet("generate", flag.ExitOnError)
	set := fs.String("set", "v1", "vector set: v1, v2 or v3")
	out := fs.String("out", "interop/pq/v1", "vector directory")
	probeTS := fs.String("probe-ts", "packages/cose/src/pq-probe-vector.ts", "compiled probe constants (v1 only)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	switch *set {
	case "v1":
	case "v2":
		if given["probe-ts"] {
			fmt.Fprintf(os.Stderr, "pq-interop: generate: -probe-ts applies to -set v1 only\n")
			return 2
		}
		dir := *out
		if !given["out"] {
			dir = "interop/pq/v2"
		}
		if err := generateV2(dir); err != nil {
			return fail(err)
		}
		fmt.Printf("wrote %s\n", dir)
		return 0
	case "v3":
		if given["probe-ts"] {
			fmt.Fprintf(os.Stderr, "pq-interop: generate: -probe-ts applies to -set v1 only\n")
			return 2
		}
		dir := *out
		if !given["out"] {
			dir = "interop/pq/v3"
		}
		if err := generateV3(dir); err != nil {
			return fail(err)
		}
		fmt.Printf("wrote %s\n", dir)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "pq-interop: generate: unknown -set %q (v1, v2 or v3)\n", *set)
		return 2
	}
	edPriv := ed25519.NewKeyFromSeed(seed(seedEd))
	edRaw := edPriv.Public().(ed25519.PublicKey)
	edSPKI, err := ed25519SPKI(edRaw)
	if err != nil {
		return fail(err)
	}
	sk87, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed(seed87))
	if err != nil {
		return fail(err)
	}
	sk65, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed(seed65))
	if err != nil {
		return fail(err)
	}
	sk44, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed(seed44))
	if err != nil {
		return fail(err)
	}
	spki87, err := mlSPKI(mldsa.MLDSA87(), sk87.PublicKey().Bytes())
	if err != nil {
		return fail(err)
	}
	spki65, err := mlSPKI(mldsa.MLDSA65(), sk65.PublicKey().Bytes())
	if err != nil {
		return fail(err)
	}
	spki44, err := mlSPKI(mldsa.MLDSA44(), sk44.PublicKey().Bytes())
	if err != nil {
		return fail(err)
	}
	if len(spki87) != mlDSA87SPKI || len(spki65) != mlDSA65SPKI || len(spki44) != mlDSA44SPKI {
		return fail(errors.New("SPKI length"))
	}
	claims := fixedClaims()
	payload := receiptPayload(claims)
	classic, err := signClassic(edPriv, edSPKI, payload, ctyReceipt)
	if err != nil {
		return fail(err)
	}
	pq, tbs, err := signPQ(sk87, spki87, payload, classic, ctyReceipt, algMLDSA87, [2]int64{algEd25519, algMLDSA87}, "")
	if err != nil {
		return fail(err)
	}
	if len(pqSig(pq)) != mlDSA87SigLen {
		return fail(errors.New("positive signature length"))
	}
	if err := verifyHybrid(classic, pq, edRaw, sk87.PublicKey(), "receipt"); err != nil {
		return fail(fmt.Errorf("positive self-check: %w", err))
	}
	pins := pinsJSON{Ed25519SpkiPem: pemPublic(edSPKI), MlDsa87SpkiPem: pemPublic(spki87)}
	receipt := receiptFrom(claims, classic, pins.Ed25519SpkiPem)
	hybrid := hybridJSON{Hybrid: 1, Receipt: receipt, PqCoseHex: hex.EncodeToString(pq)}
	ctxPQ, _, err := signPQ(sk87, spki87, payload, classic, ctyReceipt, algMLDSA87, [2]int64{algEd25519, algMLDSA87}, contextV)
	if err != nil {
		return fail(err)
	}
	if err := expectML(sk87, ctxPQ, contextV, true); err != nil {
		return fail(err)
	}
	if err := expectML(sk87, ctxPQ, "", false); err != nil {
		return fail(err)
	}
	pq44, _, err := signPQ(sk44, spki44, payload, classic, ctyReceipt, algMLDSA44, [2]int64{algEd25519, algMLDSA44}, "")
	if err != nil {
		return fail(err)
	}
	if err := expectML(sk44, pq44, "", true); err != nil {
		return fail(err)
	}
	pq65, _, err := signPQ(sk65, spki65, payload, classic, ctyReceipt, algMLDSA65, [2]int64{algEd25519, algMLDSA65}, "")
	if err != nil {
		return fail(err)
	}
	if err := expectML(sk65, pq65, "", true); err != nil {
		return fail(err)
	}
	pqCT, _, err := signPQ(sk87, spki87, payload, classic, ctyCheckpoint, algMLDSA87, [2]int64{algEd25519, algMLDSA87}, "")
	if err != nil {
		return fail(err)
	}
	badDigest := sha384(classic)
	badDigest[len(badDigest)-1] ^= 0x01
	pqDigest, _, err := signPQDigest(sk87, spki87, payload, ctyReceipt, badDigest)
	if err != nil {
		return fail(err)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return fail(err)
	}
	if err := writeJSON(filepath.Join(*out, "go-hybrid-receipt.json"), hybrid); err != nil {
		return fail(err)
	}
	if err := writeJSON(filepath.Join(*out, "go-pins.json"), pins); err != nil {
		return fail(err)
	}
	vector := map[string]any{
		"sigStructureHex": "00",
		"evidence":        hybrid,
		"pins":            pins,
	}
	if err := writeJSON(filepath.Join(*out, "go-vector.json"), vector); err != nil {
		return fail(err)
	}
	probe := probeJSON{
		MessageHex:   hex.EncodeToString(tbs),
		SignatureHex: hex.EncodeToString(pqSig(pq)),
		SpkiDerHex:   hex.EncodeToString(spki87),
	}
	if err := writeJSON(filepath.Join(*out, "probe.json"), probe); err != nil {
		return fail(err)
	}
	if err := writeProbeTS(*probeTS, probe); err != nil {
		return fail(err)
	}
	negatives := []struct {
		file string
		body negativeJSON
	}{
		{"neg-wrong-context.json", negative("wrong-context", "pq-signature-bad", "pq-verify", pins, receipt, ctxPQ)},
		{"neg-alg-48.json", negative("alg-48", "pq-suite-mismatch", "pq-alg", pins, receipt, pq44)},
		{"neg-alg-49.json", negative("alg-49", "pq-suite-mismatch", "pq-alg", pins, receipt, pq65)},
		{"neg-content-type.json", negative("content-type", "pq-suite-mismatch", "content-type", pins, receipt, pqCT)},
		{"neg-digest.json", negative("digest", "pq-suite-mismatch", "pair-digest", pins, receipt, pqDigest)},
	}
	for _, n := range negatives {
		if err := writeJSON(filepath.Join(*out, n.file), n.body); err != nil {
			return fail(err)
		}
	}
	if err := writeStrictnessVectors(*out, edPriv, sk87, edRaw, edSPKI, spki87, payload, claims, pins, classic, pq, hybrid, receipt); err != nil {
		return fail(err)
	}
	prov := provenance(edSPKI, spki87)
	if err := os.WriteFile(filepath.Join(*out, "PROVENANCE.md"), []byte(prov), 0o644); err != nil {
		return fail(err)
	}
	if err := writeChecksums(*out); err != nil {
		return fail(err)
	}
	// The lying sigStructureHex must not be what verification uses.
	if err := verifyFiles(filepath.Join(*out, "go-vector.json"), filepath.Join(*out, "go-pins.json"), "receipt", true); err != nil {
		return fail(fmt.Errorf("vector envelope: %w", err))
	}
	fmt.Printf("wrote %s\n", *out)
	return 0
}

func pqSig(cose []byte) []byte {
	h, err := openSign1(cose)
	if err != nil {
		panic(err)
	}
	return h.signature
}

func expectML(sk *mldsa.PrivateKey, cose []byte, context string, want bool) error {
	opened, err := openSign1(cose)
	if err != nil {
		return err
	}
	tbs := sigStructure(opened.protected, opened.payload)
	err = mldsa.Verify(sk.PublicKey(), tbs, opened.signature, &mldsa.Options{Context: context})
	if want && err != nil {
		return err
	}
	if !want && err == nil {
		return errors.New("signature verified under a context that must fail")
	}
	return nil
}

func receiptFrom(claims receiptClaims, classic []byte, pem string) receiptJSON {
	opened, err := openSign1(classic)
	if err != nil {
		panic(err)
	}
	return receiptJSON{
		Claims:       claims,
		Signature:    base64.StdEncoding.EncodeToString(opened.signature),
		PublicKeyPem: pem,
		Encoding:     "cose",
		CoseHex:      hex.EncodeToString(classic),
	}
}

func negative(name, code, detail string, pins pinsJSON, receipt receiptJSON, pq []byte) negativeJSON {
	return negativeJSON{
		Name:            name,
		Expected:        expected{Code: code, Detail: detail},
		Pins:            pins,
		Evidence:        hybridJSON{Hybrid: 1, Receipt: receipt, PqCoseHex: hex.EncodeToString(pq)},
		SigStructureHex: "00",
	}
}

func provenance(edSPKI, pqSPKI []byte) string {
	return strings.Join([]string{
		"# PQ interop v1",
		"",
		"Reference bytes for the Cedulon hybrid profile. Private keys are not stored.",
		"Regenerating `generate` with the same Go release reproduces these bytes:",
		"ML-DSA signatures are FIPS 204 deterministic, and both seeds are SHA-256",
		"of the labels below.",
		"",
		"## Tool",
		"",
		"- Go " + runtime.Version() + " " + runtime.GOOS + "/" + runtime.GOARCH,
		"- packages: crypto/mldsa, crypto/ed25519, crypto/x509, crypto/sha256, crypto/sha512",
		"- command: `GOTOOLCHAIN=local GOPROXY=off go run -C tools/pq-interop . generate -out ../../interop/pq/v1 -probe-ts ../../packages/cose/src/pq-probe-vector.ts`",
		"- verify: `GOTOOLCHAIN=local GOPROXY=off go run -C tools/pq-interop . verify -receipt ../../interop/pq/v1/node-hybrid-receipt.json -pins ../../interop/pq/v1/node-pins.json -role receipt`",
		"- checksum: `GOTOOLCHAIN=local GOPROXY=off go run -C tools/pq-interop . checksum -dir ../../interop/pq/v1`",
		"",
		"The Node receipt is signed by `tools/pq-interop/sign-node-vector.ts` after",
		"`npm run build -w @cedulon/cose` and the receipt and checkpoint builds.",
		"That signature is hedged, so the command is not a second generator of",
		"these Go bytes. Run it only to replace the Node vector, then `checksum`.",
		"",
		"## Seeds",
		"",
		"- Ed25519: SHA-256 of `" + seedEd + "`",
		"- ML-DSA-87: SHA-256 of `" + seed87 + "`",
		"- ML-DSA-65 (COSE -49 negative only): SHA-256 of `" + seed65 + "`",
		"- ML-DSA-44 (COSE -48 negative only): SHA-256 of `" + seed44 + "`",
		"- wrong-context string: `" + contextV + "`",
		"",
		"## Pins",
		"",
		"Ed25519 SPKI DER SHA-256: " + hex.EncodeToString(sha256Sum(edSPKI)),
		"",
		"ML-DSA-87 SPKI DER SHA-256: " + hex.EncodeToString(sha256Sum(pqSPKI)),
		"",
		"The PEM texts are `go-pins.json`. `go-vector.json` carries a",
		"`sigStructureHex` of `00`. The verifier rebuilds each Sig_structure",
		"from the protected header and payload it parses and does not read that",
		"field. `probe.json` is the ML-DSA-87 public key, the PQ Sig_structure,",
		"and the deterministic signature, which the Node package embeds.",
		"",
		"## Negatives",
		"",
		"Profile negatives are valid signatures over the offending input. The",
		"classic receipt bytes of those files are the positive receipt.",
		"Encoding negatives keep that signature and change only a CBOR head",
		"or a declared length. Truncation negatives declare an array, map, or",
		"string longer than the bytes that follow. Wrapper negatives change",
		"`hybrid` or add a member. `neg-crit-unknown.json` is a valid",
		"signature whose crit names label 99. `neg-crit-empty.json` is a valid",
		"signature whose crit is an empty array. `crit-content-type.json` is a",
		"positive receipt: both protected headers carry crit [3], which Node",
		"accepts. `hybrid-one-point-zero.json` is `go-hybrid-receipt.json`",
		"with the JSON number 1.0. `neg-claims-amount.json` changes the presented",
		"amount. `neg-receipt-encoding.json` sets encoding to json.",
		"`signature-copy-ignored.json` changes the base64 signature copy and",
		"is accepted: the copy is an unsigned surface, not an acceptance condition.",
		"`neg-checkpoint-claims.json` changes the presented receiptCount.",
		"`neg-pq-hex-too-long.json` carries 131074 characters that are not hex,",
		"so the character cap refuses it before a CBOR size check.",
		"`neg-outer-evidence.json` adds a valid evidence member to the wrapper.",
		"`neg-spki-bound-pins.json` prefixes the Ed25519 PEM with 4096 `#`",
		"characters. Expected Node refusals are the `expected` member when",
		"that member is present.",
		"",
	}, "\n")
}

func sha256Sum(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

func writeProbeTS(path string, probe probeJSON) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString("// Generated by tools/pq-interop from interop/pq/v1/probe.json.\n")
	b.WriteString("// The package embeds these bytes so verification does not read the fixture path.\n")
	fmt.Fprintf(&b, "export const PQ_PROBE_MESSAGE_HEX = %q;\n", probe.MessageHex)
	fmt.Fprintf(&b, "export const PQ_PROBE_SIGNATURE_HEX = %q;\n", probe.SignatureHex)
	fmt.Fprintf(&b, "export const PQ_PROBE_SPKI_DER_HEX = %q;\n", probe.SpkiDerHex)
	return os.WriteFile(path, []byte(b.String()), 0o644)
}

func writeJSON(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return os.WriteFile(path, raw, 0o644)
}

// writeChecksums lists every file under dir, at any depth, except the
// top-level SHA256SUMS: by relative path with "/" separators, sorted, LF
// line ends. A flat directory such as v1 gets the listing it always had.
func writeChecksums(dir string) error {
	var names []string
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == "SHA256SUMS" {
			return nil
		}
		names = append(names, rel)
		return nil
	})
	if err != nil {
		return err
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		body, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil {
			return err
		}
		sum := sha256.Sum256(body)
		fmt.Fprintf(&b, "%x  %s\n", sum, name)
	}
	return os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(b.String()), 0o644)
}

func verifyCmd(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	receipt := fs.String("receipt", "", "hybrid receipt JSON, or v2/v3 vector file with -record")
	pins := fs.String("pins", "", "pinned public keys JSON, or v2/v3 pins directory with -record")
	role := fs.String("role", "receipt", "receipt or checkpoint")
	vector := fs.Bool("vector", false, "file is the vector format; its evidence member is the hybrid wrapper")
	record := fs.String("record", "receipt", "receipt (the v1 file and pins), a v2 record (v2 vector file and v2 pins directory), or a v3 record: decision-record-classic, decision-record-sha512, checkpoint-sha512 (v3 vector file and v3 pins directory)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *record != "receipt" {
		given := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
		return verifyRecordCmd(*record, *receipt, *pins, *role, given["role"], *vector)
	}
	if *receipt == "" || *pins == "" {
		usage()
		return 2
	}
	if v3AuditFileAt(*receipt) {
		if _, _, err := roleNames(*role); err != nil {
			fmt.Fprintf(os.Stderr, "pq-interop: %s\n", err.Error())
			return 1
		}
		fmt.Fprintf(os.Stderr, "pq-interop: verify: %s\n", v3AuditFileMessage)
		return 2
	}
	if err := verifyFiles(*receipt, *pins, *role, *vector); err != nil {
		fmt.Fprintf(os.Stderr, "pq-interop: %s\n", err.Error())
		return 1
	}
	fmt.Printf("ok %s\n", *role)
	return 0
}

func verifyFiles(receiptPath, pinsPath, role string, vector bool) error {
	receiptRaw, err := os.ReadFile(receiptPath)
	if err != nil {
		return err
	}
	pinsRaw, err := os.ReadFile(pinsPath)
	if err != nil {
		return err
	}
	pins, err := parsePins(pinsRaw)
	if err != nil {
		return err
	}
	return verifyRaw(receiptRaw, pins, role, vector)
}

func verifyRaw(receiptRaw []byte, pins pinsJSON, role string, vector bool) error {
	pqText, nested, err := loadHybrid(receiptRaw, role, vector)
	if err != nil {
		return err
	}
	coseText, ok := nested.get("coseHex")
	if !ok || coseText.kind != jsStr || coseText.s == "" {
		return errors.New("classic-hex-absent")
	}
	classic, err := decodeHexField(coseText.s, "classic-hex-too-long")
	if err != nil {
		return err
	}
	pq, err := decodeHexField(pqText, "pq-hex-too-long")
	if err != nil {
		return err
	}
	edDER, err := spkiFromPEM(pins.Ed25519SpkiPem, "ed25519")
	if err != nil {
		return err
	}
	pqDER, err := spkiFromPEM(pins.MlDsa87SpkiPem, "ml-dsa-87")
	if err != nil {
		return err
	}
	edParsed, err := x509.ParsePKIXPublicKey(edDER)
	if err != nil {
		return err
	}
	edRaw, ok := edParsed.(ed25519.PublicKey)
	if !ok {
		return errors.New("ed25519 pin")
	}
	pqParsed, err := x509.ParsePKIXPublicKey(pqDER)
	if err != nil {
		return err
	}
	pqKey, ok := pqParsed.(*mldsa.PublicKey)
	if !ok {
		return fmt.Errorf("ml-dsa pin %T", pqParsed)
	}
	opened, err := openSign1(classic)
	if err != nil {
		return fmt.Errorf("classic: %w", err)
	}
	if err := checkPresented(role, nested, opened.payload); err != nil {
		return err
	}
	// The outer base64 signature copy is not an acceptance condition (core-06,
	// Changes since -05): it is an unsigned surface and is not read here.
	return verifyHybrid(classic, pq, edRaw, pqKey, role)
}

func loadHybrid(raw []byte, role string, vector bool) (string, *jsonObject, error) {
	root, err := parsePresented(raw)
	if err != nil {
		return "", nil, err
	}
	if root.kind != jsObj {
		return "", nil, errors.New("presented")
	}
	doc := root
	if vector {
		ev, ok := root.obj.get("evidence")
		if !ok || ev.kind != jsObj {
			return "", nil, errors.New("presented")
		}
		doc = ev
	}
	if err := checkWrapper(doc.obj, role); err != nil {
		return "", nil, err
	}
	roleKey, _, err := roleNames(role)
	if err != nil {
		return "", nil, err
	}
	pq, ok := doc.obj.get("pqCoseHex")
	if !ok || pq.kind != jsStr {
		return "", nil, errors.New("pq-hex-type")
	}
	nested, ok := doc.obj.get(roleKey)
	if !ok || nested.kind != jsObj {
		return "", nil, errors.New("wrapper-role")
	}
	return pq.s, nested.obj, nil
}

func writeStrictnessVectors(out string, edPriv ed25519.PrivateKey, sk *mldsa.PrivateKey, edRaw ed25519.PublicKey, edSPKI, spki87, payload []byte, claims receiptClaims, pins pinsJSON, classic, pq []byte, hybrid hybridJSON, receipt receiptJSON) error {
	outer, err := noncanonicalOuterArray(pq)
	if err != nil {
		return err
	}
	widened, err := noncanonicalBstrLength(pq)
	if err != nil {
		return err
	}
	pqKey := sk.PublicKey()
	if err := mustContain(classic, outer, edRaw, pqKey, "cbor-non-deterministic"); err != nil {
		return fmt.Errorf("noncanonical head: %w", err)
	}
	if err := mustContain(classic, widened, edRaw, pqKey, "cbor-non-deterministic"); err != nil {
		return fmt.Errorf("noncanonical length: %w", err)
	}
	for _, major := range []byte{4, 5, 2} {
		if err := mustContain(classic, truncatedMajor(major), edRaw, pqKey, "cbor-too-large"); err != nil {
			return fmt.Errorf("truncated major %d: %w", major, err)
		}
	}
	for _, form := range []struct {
		crit    []int64
		include bool
	}{
		{nil, false},
		{[]int64{1}, true},
		{[]int64{3}, true},
		{[]int64{4}, true},
		{[]int64{1, 3, 4}, true},
		{[]int64{4, 1, 3}, true},
	} {
		left, right, err := signCrit(edPriv, sk, edSPKI, spki87, payload, form.crit, form.include, nil)
		if err != nil {
			return err
		}
		if err := mustVerify(left, right, edRaw, pqKey); err != nil {
			return fmt.Errorf("crit %v: %w", form.crit, err)
		}
	}
	leftEmpty, rightEmpty, err := signCrit(edPriv, sk, edSPKI, spki87, payload, []int64{}, true, nil)
	if err != nil {
		return err
	}
	if err := mustContain(leftEmpty, rightEmpty, edRaw, pqKey, "cose-protected-header"); err != nil {
		return fmt.Errorf("crit empty: %w", err)
	}
	for _, crit := range [][]int64{{3, 3}, {99}} {
		left, right, err := signCrit(edPriv, sk, edSPKI, spki87, payload, crit, true, nil)
		if err != nil {
			return err
		}
		if err := mustContain(left, right, edRaw, pqKey, "cose-protected-header"); err != nil {
			return fmt.Errorf("crit %v: %w", crit, err)
		}
	}
	classicCrit, pqCrit, err := signCrit(edPriv, sk, edSPKI, spki87, payload, []int64{3}, true, nil)
	if err != nil {
		return err
	}
	unknownHeader := protectedHeaderCrit(algMLDSA87, kidOf(spki87), ctyReceipt, pairValue([2]int64{algEd25519, algMLDSA87}, sha384(classic)), []int64{99}, true, [][2][]byte{{encodeInt(99), encodeBool(true)}})
	unknownSig, err := signMLDSA(sk, sigStructure(unknownHeader, payload), "")
	if err != nil {
		return err
	}
	unknownPQ := encodeSign1(unknownHeader, payload, unknownSig)
	if err := mustContain(classic, unknownPQ, edRaw, pqKey, "cose-protected-header"); err != nil {
		return fmt.Errorf("crit 99: %w", err)
	}
	emptyHeader := protectedHeaderCrit(algMLDSA87, kidOf(spki87), ctyReceipt, pairValue([2]int64{algEd25519, algMLDSA87}, sha384(classic)), []int64{}, true, nil)
	emptySig, err := signMLDSA(sk, sigStructure(emptyHeader, payload), "")
	if err != nil {
		return err
	}
	emptyPQ := encodeSign1(emptyHeader, payload, emptySig)
	if err := mustContain(classic, emptyPQ, edRaw, pqKey, "cose-protected-header"); err != nil {
		return fmt.Errorf("crit empty pq: %w", err)
	}
	critHybrid := hybridJSON{Hybrid: 1, Receipt: receiptFrom(claims, classicCrit, pins.Ed25519SpkiPem), PqCoseHex: hex.EncodeToString(pqCrit)}
	if err := writeJSON(filepath.Join(out, "crit-content-type.json"), critHybrid); err != nil {
		return err
	}
	encoded := []struct {
		file   string
		name   string
		detail string
		pq     []byte
	}{
		{"neg-noncanonical-head.json", "noncanonical-head", "cbor-non-deterministic", outer},
		{"neg-noncanonical-length.json", "noncanonical-length", "cbor-non-deterministic", widened},
		{"neg-truncated-array.json", "truncated-array", "cbor-too-large", truncatedMajor(4)},
		{"neg-truncated-map.json", "truncated-map", "cbor-too-large", truncatedMajor(5)},
		{"neg-truncated-string.json", "truncated-string", "cbor-too-large", truncatedMajor(2)},
		{"neg-crit-unknown.json", "crit-unknown", "cose-protected-header", unknownPQ},
		{"neg-crit-empty.json", "crit-empty", "cose-protected-header", emptyPQ},
	}
	for _, n := range encoded {
		body := negative(n.name, "pq-signature-bad", n.detail, pins, receipt, n.pq)
		if err := writeJSON(filepath.Join(out, n.file), body); err != nil {
			return err
		}
	}
	versioned := hybrid
	versioned.Hybrid = 2
	if err := writeJSON(filepath.Join(out, "neg-wrapper-version.json"), negativeBody("wrapper-version", "pq-suite-mismatch", "wrapper-version", pins, versioned)); err != nil {
		return err
	}
	rawHybrid, err := json.Marshal(hybrid)
	if err != nil {
		return err
	}
	var evidence map[string]any
	if err := json.Unmarshal(rawHybrid, &evidence); err != nil {
		return err
	}
	evidence["extra"] = true
	if err := writeNegativeMap(filepath.Join(out, "neg-wrapper-members.json"), "wrapper-members", "pq-suite-mismatch", "wrapper-members", pins, evidence); err != nil {
		return err
	}
	if err := writePresentedVectors(out, edPriv, sk, edSPKI, spki87, pins, pq, hybrid, receipt); err != nil {
		return err
	}
	pinsPath := filepath.Join(out, "go-pins.json")
	boundPins := filepath.Join(out, "neg-spki-bound-pins.json")
	checks := []struct {
		file   string
		pins   string
		role   string
		detail string
		ok     bool
		vector bool
	}{
		{"crit-content-type.json", pinsPath, "receipt", "", true, false},
		{"neg-noncanonical-head.json", pinsPath, "receipt", "cbor-non-deterministic", false, true},
		{"neg-noncanonical-length.json", pinsPath, "receipt", "cbor-non-deterministic", false, true},
		{"neg-truncated-array.json", pinsPath, "receipt", "cbor-too-large", false, true},
		{"neg-truncated-map.json", pinsPath, "receipt", "cbor-too-large", false, true},
		{"neg-truncated-string.json", pinsPath, "receipt", "cbor-too-large", false, true},
		{"neg-crit-unknown.json", pinsPath, "receipt", "cose-protected-header", false, true},
		{"neg-crit-empty.json", pinsPath, "receipt", "cose-protected-header", false, true},
		{"neg-wrapper-version.json", pinsPath, "receipt", "wrapper-version", false, true},
		{"neg-wrapper-members.json", pinsPath, "receipt", "wrapper-members", false, true},
		{"neg-claims-amount.json", pinsPath, "receipt", "claims", false, true},
		{"neg-receipt-encoding.json", pinsPath, "receipt", "receipt-encoding", false, true},
		{"signature-copy-ignored.json", pinsPath, "receipt", "", true, false},
		{"neg-checkpoint-claims.json", pinsPath, "checkpoint", "claims", false, true},
		{"neg-pq-hex-too-long.json", pinsPath, "receipt", "pq-hex-too-long", false, true},
		{"neg-outer-evidence.json", pinsPath, "receipt", "wrapper-members", false, false},
		{"hybrid-one-point-zero.json", pinsPath, "receipt", "", true, false},
		{"go-hybrid-receipt.json", boundPins, "receipt", "spki-bound", false, false},
	}
	for _, c := range checks {
		err := verifyFiles(filepath.Join(out, c.file), c.pins, c.role, c.vector)
		if c.ok {
			if err != nil {
				return fmt.Errorf("%s: %w", c.file, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.detail) {
			return fmt.Errorf("%s: want %s, got %v", c.file, c.detail, err)
		}
	}
	return nil
}

func writePresentedVectors(out string, edPriv ed25519.PrivateKey, sk *mldsa.PrivateKey, edSPKI, spki87 []byte, pins pinsJSON, pq []byte, hybrid hybridJSON, receipt receiptJSON) error {
	changed := receipt
	changed.Claims.Amount = "3"
	if err := writeJSON(filepath.Join(out, "neg-claims-amount.json"), negative("claims-amount", "pq-suite-mismatch", "claims", pins, changed, pq)); err != nil {
		return err
	}
	asJSON := receipt
	asJSON.Encoding = "json"
	if err := writeJSON(filepath.Join(out, "neg-receipt-encoding.json"), negative("receipt-encoding", "pq-suite-mismatch", "receipt-encoding", pins, asJSON, pq)); err != nil {
		return err
	}
	copied := receipt
	sig := []byte(copied.Signature)
	if len(sig) == 0 {
		return errors.New("signature")
	}
	if sig[0] == 'A' {
		sig[0] = 'B'
	} else {
		sig[0] = 'A'
	}
	copied.Signature = string(sig)
	if err := writeJSON(filepath.Join(out, "signature-copy-ignored.json"), hybridJSON{Hybrid: 1, Receipt: copied, PqCoseHex: hex.EncodeToString(pq)}); err != nil {
		return err
	}
	payload := checkpointPayload()
	classicCP, err := signClassic(edPriv, edSPKI, payload, ctyCheckpoint)
	if err != nil {
		return err
	}
	pqCP, _, err := signPQ(sk, spki87, payload, classicCP, ctyCheckpoint, algMLDSA87, [2]int64{algEd25519, algMLDSA87}, "")
	if err != nil {
		return err
	}
	good, err := json.Marshal(checkpointEvidence(classicCP, pqCP, pins, 0))
	if err != nil {
		return err
	}
	if err := verifyRaw(good, pins, "checkpoint", false); err != nil {
		return fmt.Errorf("checkpoint positive: %w", err)
	}
	if err := writeNegativeMap(filepath.Join(out, "neg-checkpoint-claims.json"), "checkpoint-claims", "pq-suite-mismatch", "claims", pins, checkpointEvidence(classicCP, pqCP, pins, 1)); err != nil {
		return err
	}
	long := hybrid
	long.PqCoseHex = strings.Repeat("g", hybridHexMax+2)
	if len(long.PqCoseHex) != 131074 {
		return fmt.Errorf("hex length %d", len(long.PqCoseHex))
	}
	if err := writeJSON(filepath.Join(out, "neg-pq-hex-too-long.json"), negativeBody("pq-hex-too-long", "pq-signature-bad", "pq-hex-too-long", pins, long)); err != nil {
		return err
	}
	encoded, err := json.Marshal(hybrid)
	if err != nil {
		return err
	}
	var inner map[string]any
	if err := json.Unmarshal(encoded, &inner); err != nil {
		return err
	}
	outer := map[string]any{
		"hybrid":    inner["hybrid"],
		"receipt":   inner["receipt"],
		"pqCoseHex": inner["pqCoseHex"],
		"evidence":  inner,
	}
	if err := writeJSON(filepath.Join(out, "neg-outer-evidence.json"), outer); err != nil {
		return err
	}
	if err := writeHybridOnePointZero(filepath.Join(out, "hybrid-one-point-zero.json"), hybrid); err != nil {
		return err
	}
	one, err := os.ReadFile(filepath.Join(out, "hybrid-one-point-zero.json"))
	if err != nil {
		return err
	}
	if !bytes.Contains(one, []byte(`"hybrid": 1.0`)) {
		return errors.New("hybrid 1.0 token")
	}
	bound := pins
	bound.Ed25519SpkiPem = strings.Repeat("#", spkiTextMax) + "\n" + pins.Ed25519SpkiPem
	if len(bound.Ed25519SpkiPem) <= spkiTextMax {
		return errors.New("spki preamble")
	}
	return writeJSON(filepath.Join(out, "neg-spki-bound-pins.json"), bound)
}

func checkpointEvidence(classic, pq []byte, pins pinsJSON, receiptCount int64) map[string]any {
	return map[string]any{
		"hybrid": 1,
		"checkpoint": map[string]any{
			"claims": map[string]any{
				"epoch":              1,
				"startMs":            1,
				"endMs":              2,
				"receiptCount":       receiptCount,
				"chainHeadHash":      nil,
				"totals":             map[string]any{},
				"prevCheckpointHash": nil,
			},
			"publicKeyPem": pins.Ed25519SpkiPem,
			"encoding":     "cose",
			"coseHex":      hex.EncodeToString(classic),
		},
		"pqCoseHex": hex.EncodeToString(pq),
	}
}

func writeHybridOnePointZero(path string, hybrid hybridJSON) error {
	raw, err := json.MarshalIndent(hybrid, "", "  ")
	if err != nil {
		return err
	}
	old := []byte(`"hybrid": 1,`)
	if !bytes.Contains(raw, old) {
		return errors.New("hybrid 1 token")
	}
	raw = bytes.Replace(raw, old, []byte(`"hybrid": 1.0,`), 1)
	if bytes.Contains(raw, old) {
		return errors.New("hybrid 1 token remained")
	}
	raw = append(raw, '\n')
	return os.WriteFile(path, raw, 0o644)
}

func signCrit(edPriv ed25519.PrivateKey, sk *mldsa.PrivateKey, edSPKI, spki, payload []byte, crit []int64, include bool, extra [][2][]byte) ([]byte, []byte, error) {
	header := protectedHeaderCrit(algEd25519, kidOf(edSPKI), ctyReceipt, nil, crit, include, nil)
	classicSig := ed25519.Sign(edPriv, sigStructure(header, payload))
	if len(classicSig) != edSigLen {
		return nil, nil, errors.New("ed25519 signature length")
	}
	classic := encodeSign1(header, payload, classicSig)
	pqHeader := protectedHeaderCrit(algMLDSA87, kidOf(spki), ctyReceipt, pairValue([2]int64{algEd25519, algMLDSA87}, sha384(classic)), crit, include, extra)
	sig, err := signMLDSA(sk, sigStructure(pqHeader, payload), "")
	if err != nil {
		return nil, nil, err
	}
	return classic, encodeSign1(pqHeader, payload, sig), nil
}

func negativeBody(name, code, detail string, pins pinsJSON, evidence hybridJSON) negativeJSON {
	return negativeJSON{
		Name:            name,
		Expected:        expected{Code: code, Detail: detail},
		Pins:            pins,
		Evidence:        evidence,
		SigStructureHex: "00",
	}
}

func writeNegativeMap(path, name, code, detail string, pins pinsJSON, evidence any) error {
	return writeJSON(path, map[string]any{
		"name":            name,
		"expected":        expected{Code: code, Detail: detail},
		"pins":            pins,
		"evidence":        evidence,
		"sigStructureHex": "00",
	})
}

func mustVerify(classic, pq []byte, ed ed25519.PublicKey, key *mldsa.PublicKey) error {
	return verifyHybrid(classic, pq, ed, key, "receipt")
}

func mustContain(classic, pq []byte, ed ed25519.PublicKey, key *mldsa.PublicKey, detail string) error {
	err := verifyHybrid(classic, pq, ed, key, "receipt")
	if err == nil {
		return fmt.Errorf("accepted input that must fail %s", detail)
	}
	if !strings.Contains(err.Error(), detail) {
		return fmt.Errorf("want %s, got %v", detail, err)
	}
	return nil
}

func checksumCmd(args []string) int {
	fs := flag.NewFlagSet("checksum", flag.ExitOnError)
	dir := fs.String("dir", "interop/pq/v1", "vector directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if err := writeChecksums(*dir); err != nil {
		return fail(err)
	}
	fmt.Printf("wrote %s\n", filepath.Join(*dir, "SHA256SUMS"))
	return 0
}

func fail(err error) int {
	fmt.Fprintf(os.Stderr, "pq-interop: %s\n", err.Error())
	return 1
}
