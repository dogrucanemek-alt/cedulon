package runner

import (
	"encoding/json"
	"errors"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// jsVal is one JSON.parse value. Member names are exact, a repeated name keeps
// the last value, numbers are IEEE-754 doubles (including -0), and a
// \uD800–\uDFFF escape that is not a pair is stored as WTF-8 so a later
// canonical comparison can refuse it the way JSON.parse keeps the surrogate.

type jsKind int

const (
	jsNull jsKind = iota
	jsBool
	jsNum
	jsStr
	jsArr
	jsObj
)

type jsVal struct {
	kind jsKind
	b    bool
	n    float64
	s    string
	arr  []jsVal
	obj  *jsonObject
}

type jsonObject struct {
	keys []string
	vals map[string]jsVal
}

func (o *jsonObject) get(key string) (jsVal, bool) {
	if o == nil {
		return jsVal{}, false
	}
	v, ok := o.vals[key]
	return v, ok
}

func (o *jsonObject) has(key string) bool {
	_, ok := o.get(key)
	return ok
}

type jsParser struct {
	s string
	i int
}

func parseJSON(raw []byte) (jsVal, error) {
	p := jsParser{s: string(raw)}
	p.skip()
	if p.i >= len(p.s) {
		return jsVal{}, errors.New("json")
	}
	v, err := p.value(0)
	if err != nil {
		return jsVal{}, err
	}
	p.skip()
	if p.i != len(p.s) {
		return jsVal{}, errors.New("json")
	}
	return v, nil
}

func (p *jsParser) skip() {
	for p.i < len(p.s) {
		switch p.s[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *jsParser) value(depth int) (jsVal, error) {
	if depth > presentedJSONMaxDepth {
		return jsVal{}, errors.New("json")
	}
	if p.i >= len(p.s) {
		return jsVal{}, errors.New("json")
	}
	switch p.s[p.i] {
	case 'n':
		return p.lit("null", jsVal{kind: jsNull})
	case 't':
		return p.lit("true", jsVal{kind: jsBool, b: true})
	case 'f':
		return p.lit("false", jsVal{kind: jsBool, b: false})
	case '"':
		s, err := p.str()
		if err != nil {
			return jsVal{}, err
		}
		return jsVal{kind: jsStr, s: s}, nil
	case '[':
		return p.array(depth)
	case '{':
		return p.object(depth)
	default:
		return p.number()
	}
}

func (p *jsParser) lit(word string, v jsVal) (jsVal, error) {
	if !strings.HasPrefix(p.s[p.i:], word) {
		return jsVal{}, errors.New("json")
	}
	p.i += len(word)
	return v, nil
}

func (p *jsParser) array(depth int) (jsVal, error) {
	p.i++
	var items []jsVal
	for {
		p.skip()
		if p.i < len(p.s) && p.s[p.i] == ']' {
			p.i++
			return jsVal{kind: jsArr, arr: items}, nil
		}
		if len(items) > 0 {
			if p.i >= len(p.s) || p.s[p.i] != ',' {
				return jsVal{}, errors.New("json")
			}
			p.i++
			p.skip()
		}
		item, err := p.value(depth + 1)
		if err != nil {
			return jsVal{}, err
		}
		items = append(items, item)
	}
}

func (p *jsParser) object(depth int) (jsVal, error) {
	p.i++
	obj := &jsonObject{vals: map[string]jsVal{}}
	for {
		p.skip()
		if p.i < len(p.s) && p.s[p.i] == '}' {
			p.i++
			return jsVal{kind: jsObj, obj: obj}, nil
		}
		if len(obj.keys) > 0 {
			if p.i >= len(p.s) || p.s[p.i] != ',' {
				return jsVal{}, errors.New("json")
			}
			p.i++
			p.skip()
		}
		if p.i >= len(p.s) || p.s[p.i] != '"' {
			return jsVal{}, errors.New("json")
		}
		key, err := p.str()
		if err != nil {
			return jsVal{}, err
		}
		p.skip()
		if p.i >= len(p.s) || p.s[p.i] != ':' {
			return jsVal{}, errors.New("json")
		}
		p.i++
		p.skip()
		val, err := p.value(depth + 1)
		if err != nil {
			return jsVal{}, err
		}
		if _, seen := obj.vals[key]; !seen {
			obj.keys = append(obj.keys, key)
		}
		obj.vals[key] = val
	}
}

func (p *jsParser) str() (string, error) {
	if p.i >= len(p.s) || p.s[p.i] != '"' {
		return "", errors.New("json")
	}
	p.i++
	var b []byte
	for p.i < len(p.s) {
		c := p.s[p.i]
		if c == '"' {
			p.i++
			return string(b), nil
		}
		if c == '\\' {
			p.i++
			if p.i >= len(p.s) {
				return "", errors.New("json")
			}
			esc := p.s[p.i]
			p.i++
			switch esc {
			case '"', '\\', '/':
				b = append(b, esc)
			case 'b':
				b = append(b, '\b')
			case 'f':
				b = append(b, '\f')
			case 'n':
				b = append(b, '\n')
			case 'r':
				b = append(b, '\r')
			case 't':
				b = append(b, '\t')
			case 'u':
				r, err := p.u4()
				if err != nil {
					return "", err
				}
				var aerr error
				b, aerr = p.appendRune(b, r)
				if aerr != nil {
					return "", aerr
				}
			default:
				return "", errors.New("json")
			}
			continue
		}
		if c < 0x20 {
			return "", errors.New("json")
		}
		b = append(b, c)
		p.i++
	}
	return "", errors.New("json")
}

func (p *jsParser) u4() (rune, error) {
	if p.i+4 > len(p.s) {
		return 0, errors.New("json")
	}
	var r rune
	for k := 0; k < 4; k++ {
		c := p.s[p.i]
		p.i++
		var d rune
		switch {
		case c >= '0' && c <= '9':
			d = rune(c - '0')
		case c >= 'a' && c <= 'f':
			d = rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = rune(c-'A') + 10
		default:
			return 0, errors.New("json")
		}
		r = r<<4 | d
	}
	return r, nil
}

// appendRune keeps an unpaired surrogate. A high surrogate followed by a low
// surrogate becomes one scalar, which is what JSON.parse does.
func (p *jsParser) appendRune(b []byte, r rune) ([]byte, error) {
	if r < 0xD800 || r > 0xDFFF {
		return utf8.AppendRune(b, r), nil
	}
	if r <= 0xDBFF && p.i+6 <= len(p.s) && p.s[p.i] == '\\' && p.s[p.i+1] == 'u' {
		saved := p.i
		p.i += 2
		low, err := p.u4()
		if err != nil {
			return nil, err
		}
		if low >= 0xDC00 && low <= 0xDFFF {
			cp := 0x10000 + (int(r)-0xD800)<<10 + (int(low) - 0xDC00)
			return utf8.AppendRune(b, rune(cp)), nil
		}
		p.i = saved
	}
	return appendWTF(b, r), nil
}

func appendWTF(b []byte, r rune) []byte {
	return append(b,
		0xE0|byte(r>>12),
		0x80|byte(r>>6)&0x3F,
		0x80|byte(r)&0x3F,
	)
}

func (p *jsParser) number() (jsVal, error) {
	start := p.i
	if p.i < len(p.s) && p.s[p.i] == '-' {
		p.i++
	}
	if p.i >= len(p.s) || p.s[p.i] < '0' || p.s[p.i] > '9' {
		return jsVal{}, errors.New("json")
	}
	if p.s[p.i] == '0' {
		p.i++
	} else {
		for p.i < len(p.s) && p.s[p.i] >= '0' && p.s[p.i] <= '9' {
			p.i++
		}
	}
	if p.i < len(p.s) && p.s[p.i] == '.' {
		p.i++
		if p.i >= len(p.s) || p.s[p.i] < '0' || p.s[p.i] > '9' {
			return jsVal{}, errors.New("json")
		}
		for p.i < len(p.s) && p.s[p.i] >= '0' && p.s[p.i] <= '9' {
			p.i++
		}
	}
	if p.i < len(p.s) && (p.s[p.i] == 'e' || p.s[p.i] == 'E') {
		p.i++
		if p.i < len(p.s) && (p.s[p.i] == '+' || p.s[p.i] == '-') {
			p.i++
		}
		if p.i >= len(p.s) || p.s[p.i] < '0' || p.s[p.i] > '9' {
			return jsVal{}, errors.New("json")
		}
		for p.i < len(p.s) && p.s[p.i] >= '0' && p.s[p.i] <= '9' {
			p.i++
		}
	}
	token := p.s[start:p.i]
	f, err := jsonFloat(token)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return jsVal{}, errors.New("json")
	}
	return jsVal{kind: jsNum, n: f}, nil
}

// presentedJSONMaxBytes is the whole evidence file and the whole pin file.
// 262144 leaves room for one hex field at the 131072-character envelope cap
// and refuses a second copy of that cap. presentedJSONMaxDepth counts the
// top-level value as 0. A value deeper than 64 is refused wherever it sits.
const (
	presentedJSONMaxBytes = 262144
	presentedJSONMaxDepth = 64
)

// parsePresented admits raw file bytes before any member is used.
func parsePresented(raw []byte) (jsVal, error) {
	if len(raw) > presentedJSONMaxBytes {
		return jsVal{}, errors.New("presented-too-large")
	}
	if !utf8.Valid(raw) {
		return jsVal{}, errors.New("presented-utf8")
	}
	v, err := parseJSON(raw)
	if err != nil {
		return jsVal{}, errors.New("presented")
	}
	return v, nil
}

// parsePins uses the evidence reader. A repeated name keeps the last value.
// The two pin members must be strings; PEM bounds apply after this.
func parsePins(raw []byte) (pinsJSON, error) {
	v, err := parsePresented(raw)
	if err != nil {
		return pinsJSON{}, err
	}
	if v.kind != jsObj {
		return pinsJSON{}, errors.New("pins")
	}
	ed, ok := v.obj.get("ed25519SpkiPem")
	if !ok || ed.kind != jsStr {
		return pinsJSON{}, errors.New("pins")
	}
	pq, ok := v.obj.get("mlDsa87SpkiPem")
	if !ok || pq.kind != jsStr {
		return pinsJSON{}, errors.New("pins")
	}
	return pinsJSON{Ed25519SpkiPem: ed.s, MlDsa87SpkiPem: pq.s}, nil
}

// jsonFloat is the number JSON.parse produces. strconv.ParseFloat stops
// adding exponent digits once the exponent reaches 10000, so a long run of
// zeros and a larger exponent can become a finite double. Scale to the true
// power of ten, then parse that short token. Overflow is ±Inf.
func jsonFloat(token string) (float64, error) {
	neg := false
	i := 0
	if len(token) > 0 && token[0] == '-' {
		neg = true
		i++
	}
	intStart := i
	for i < len(token) && token[i] >= '0' && token[i] <= '9' {
		i++
	}
	intDigits := token[intStart:i]
	fracDigits := ""
	if i < len(token) && token[i] == '.' {
		i++
		fracStart := i
		for i < len(token) && token[i] >= '0' && token[i] <= '9' {
			i++
		}
		fracDigits = token[fracStart:i]
	}
	expMag := 0
	expNeg := false
	if i < len(token) && (token[i] == 'e' || token[i] == 'E') {
		i++
		if i < len(token) && (token[i] == '+' || token[i] == '-') {
			expNeg = token[i] == '-'
			i++
		}
		for i < len(token) && token[i] >= '0' && token[i] <= '9' {
			if expMag > 100_000_000 {
				expMag = 100_000_001
			} else {
				expMag = expMag*10 + int(token[i]-'0')
			}
			i++
		}
	}
	exp := expMag
	if expNeg {
		exp = -expMag
	}
	digits := intDigits + fracDigits
	exp10 := int64(exp) - int64(len(fracDigits))
	cut := 0
	for cut < len(digits) && digits[cut] == '0' {
		cut++
	}
	digits = digits[cut:]
	sign := ""
	if neg {
		sign = "-"
	}
	if len(digits) == 0 {
		return strconv.ParseFloat(sign+"0", 64)
	}
	sciExp := exp10 + int64(len(digits)) - 1
	if sciExp > 10000 {
		return strconv.ParseFloat(sign+"1e9999", 64)
	}
	if sciExp < -10000 {
		return strconv.ParseFloat(sign+"1e-9999", 64)
	}
	if len(digits) > 800 {
		sticky := false
		for _, c := range digits[800:] {
			if c != '0' {
				sticky = true
				break
			}
		}
		digits = digits[:800]
		if sticky {
			digits += "1"
		}
	}
	var b strings.Builder
	b.WriteString(sign)
	b.WriteByte(digits[0])
	if len(digits) > 1 {
		b.WriteByte('.')
		b.WriteString(digits[1:])
	}
	b.WriteByte('e')
	b.WriteString(strconv.FormatInt(sciExp, 10))
	return strconv.ParseFloat(b.String(), 64)
}

func looksClassicJS(o *jsonObject) bool {
	return o.has("claims") || o.has("coseHex") || o.has("encoding") || o.has("signature") || o.has("publicKeyPem")
}

func roleNames(role string) (string, string, error) {
	switch role {
	case "receipt":
		return "receipt", "checkpoint", nil
	case "checkpoint":
		return "checkpoint", "receipt", nil
	default:
		return "", "", errors.New("role")
	}
}

// checkWrapper reads only the outer object's own names and the types of
// hybrid, the role member, and pqCoseHex. Nested receipt or checkpoint
// fields are not inspected here.
func checkWrapper(o *jsonObject, role string) error {
	roleKey, other, err := roleNames(role)
	if err != nil {
		return err
	}
	hybrid, ok := o.get("hybrid")
	if !ok {
		if looksClassicJS(o) {
			return errors.New("legacy-object")
		}
		return errors.New("wrapper-members")
	}
	if hybrid.kind != jsNum || hybrid.n != 1 {
		return errors.New("wrapper-version")
	}
	if o.has(other) && !o.has(roleKey) {
		return errors.New("wrapper-role")
	}
	for _, key := range o.keys {
		if key != "hybrid" && key != roleKey && key != "pqCoseHex" {
			return errors.New("wrapper-members")
		}
	}
	child, ok := o.get(roleKey)
	if !ok || child.kind != jsObj {
		return errors.New("wrapper-role")
	}
	pq, ok := o.get("pqCoseHex")
	if !ok || (pq.kind == jsStr && pq.s == "") {
		return errors.New("pq-absent")
	}
	if pq.kind != jsStr {
		return errors.New("pq-hex-type")
	}
	return nil
}

func anyToJS(v any) jsVal {
	switch t := v.(type) {
	case nil:
		return jsVal{kind: jsNull}
	case bool:
		return jsVal{kind: jsBool, b: t}
	case float64:
		return jsVal{kind: jsNum, n: t}
	case string:
		return jsVal{kind: jsStr, s: t}
	case map[string]any:
		o := &jsonObject{vals: map[string]jsVal{}}
		for key, val := range t {
			o.keys = append(o.keys, key)
			o.vals[key] = anyToJS(val)
		}
		return jsVal{kind: jsObj, obj: o}
	case []any:
		arr := make([]jsVal, len(t))
		for i, val := range t {
			arr[i] = anyToJS(val)
		}
		return jsVal{kind: jsArr, arr: arr}
	default:
		return jsVal{kind: jsKind(-1)}
	}
}

// canon is the equality used for presented claims. It follows canonical():
// -0 and 0 are one number, a lone surrogate refuses, and object keys are sorted.
func canon(v jsVal) (string, error) {
	var b strings.Builder
	if err := writeCanon(&b, v); err != nil {
		return "", err
	}
	return b.String(), nil
}

func writeCanon(b *strings.Builder, v jsVal) error {
	switch v.kind {
	case jsNull:
		b.WriteString("null")
		return nil
	case jsBool:
		if v.b {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
		return nil
	case jsNum:
		text, err := jsNumberText(v.n)
		if err != nil {
			return err
		}
		b.WriteString(text)
		return nil
	case jsStr:
		return writeCanonString(b, v.s)
	case jsArr:
		b.WriteByte('[')
		for i, item := range v.arr {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanon(b, item); err != nil {
				return err
			}
		}
		b.WriteByte(']')
		return nil
	case jsObj:
		if v.obj == nil {
			return errors.New("claims")
		}
		keys := append([]string(nil), v.obj.keys...)
		for _, key := range keys {
			if !utf8.ValidString(key) {
				return errors.New("lone-surrogate")
			}
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, key := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanonString(b, key); err != nil {
				return err
			}
			b.WriteByte(':')
			if err := writeCanon(b, v.obj.vals[key]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
		return nil
	default:
		return errors.New("claims")
	}
}

func writeCanonString(b *strings.Builder, s string) error {
	if !utf8.ValidString(s) {
		return errors.New("lone-surrogate")
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	b.Write(raw)
	return nil
}

// jsNumberText folds -0 to 0, the way JSON.stringify does, and refuses a
// non-finite value, the way canonical() does. Equal floats use one spelling,
// so 1.0 and 1 compare equal.
func jsNumberText(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", errors.New("non-finite-number")
	}
	if f == 0 {
		return "0", nil
	}
	return strconv.FormatFloat(f, 'f', -1, 64), nil
}
