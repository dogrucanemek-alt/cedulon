package runner

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sort"
	"unicode/utf8"
)

func encodeUint(major byte, n uint64) []byte {
	hi := major << 5
	switch {
	case n < 24:
		return []byte{hi | byte(n)}
	case n < 256:
		return []byte{hi | 24, byte(n)}
	case n < 65536:
		out := []byte{hi | 25, 0, 0}
		binary.BigEndian.PutUint16(out[1:], uint16(n))
		return out
	case n <= 0xffffffff:
		out := make([]byte, 5)
		out[0] = hi | 26
		binary.BigEndian.PutUint32(out[1:], uint32(n))
		return out
	default:
		out := make([]byte, 9)
		out[0] = hi | 27
		binary.BigEndian.PutUint64(out[1:], n)
		return out
	}
}

func encodeInt(n int64) []byte {
	if n >= 0 {
		return encodeUint(0, uint64(n))
	}
	return encodeUint(1, uint64(-1-n))
}

func encodeText(s string) []byte {
	b := []byte(s)
	return append(encodeUint(3, uint64(len(b))), b...)
}

func encodeBstr(b []byte) []byte {
	return append(encodeUint(2, uint64(len(b))), b...)
}

func encodeBool(v bool) []byte {
	if v {
		return []byte{0xf5}
	}
	return []byte{0xf4}
}

func encodeNull() []byte {
	return []byte{0xf6}
}

func encodeArray(items [][]byte) []byte {
	out := encodeUint(4, uint64(len(items)))
	for _, item := range items {
		out = append(out, item...)
	}
	return out
}

func encodeMap(kvs [][2][]byte) []byte {
	sort.Slice(kvs, func(i, j int) bool {
		return bytes.Compare(kvs[i][0], kvs[j][0]) < 0
	})
	out := encodeUint(5, uint64(len(kvs)))
	for _, kv := range kvs {
		out = append(out, kv[0]...)
		out = append(out, kv[1]...)
	}
	return out
}

type cborVal struct {
	neg   bool
	uint  uint64
	bstr  []byte
	text  string
	arr   []cborVal
	pairs []cborPair
	kind  byte
	tf    bool
}

type cborPair struct {
	key cborVal
	val cborVal
}

const (
	kindUint = 'u'
	kindNint = 'n'
	kindBstr = 'b'
	kindText = 't'
	kindArr  = 'a'
	kindMap  = 'm'
	kindBool = 'f'
	kindNull = 'z'
	// kindSimple is a simple value in its two-octet form (0xf8 n, n >= 32),
	// read only by decodeCborSimple: the SD-CWT redacted-claim-keys label 59.
	kindSimple = 's'
)

// The same limits as packages/cose/src/cbor.ts. A declared count is refused
// before make, so a short buffer cannot allocate its claimed size.
const (
	maxBytes    = 65536
	maxDepth    = 16
	maxElements = 4096
	maxString   = 16384
	maxSafe     = 9007199254740991
)

type reader struct {
	b      []byte
	i      int
	simple bool
	// strMax bounds each text and byte string.
	strMax uint64
}

func decodeCbor(b []byte) (cborVal, error) {
	return decodeWith(b, false, maxString)
}

// decodeCborStringBound is decodeCborWithStringBound of cbor.ts: decodeCbor
// with strMax as the bound of each text and byte string; every other bound
// and rule is the same. Only the outer array of the SLH-DSA checkpoint
// object uses it, for its 29,792-octet signature.
func decodeCborStringBound(b []byte, strMax int) (cborVal, error) {
	return decodeWith(b, false, uint64(strMax))
}

// decodeCborSimple is decodeCbor that also reads two-octet simple values, as
// the blinded receipt's payload carries one as a map key.
func decodeCborSimple(b []byte) (cborVal, error) {
	return decodeWith(b, true, maxString)
}

func decodeWith(b []byte, simple bool, strMax uint64) (cborVal, error) {
	if len(b) > maxBytes {
		return cborVal{}, errors.New("cbor-too-large")
	}
	r := reader{b: b, simple: simple, strMax: strMax}
	v, err := r.val(0)
	if err != nil {
		return cborVal{}, err
	}
	if r.i != len(r.b) {
		return cborVal{}, errors.New("cbor-trailing")
	}
	again, err := encodeVal(v)
	if err != nil {
		return cborVal{}, err
	}
	if !bytes.Equal(again, b) {
		return cborVal{}, errors.New("cbor-non-deterministic")
	}
	return v, nil
}

func (r *reader) val(depth int) (cborVal, error) {
	if depth > maxDepth {
		return cborVal{}, errors.New("cbor-too-deep")
	}
	if r.i >= len(r.b) {
		return cborVal{}, errors.New("cbor-eof")
	}
	ib := r.b[r.i]
	r.i++
	major := ib >> 5
	ai := ib & 31
	if ib == 0xf4 {
		return cborVal{kind: kindBool, tf: false}, nil
	}
	if ib == 0xf5 {
		return cborVal{kind: kindBool, tf: true}, nil
	}
	if ib == 0xf6 {
		return cborVal{kind: kindNull}, nil
	}
	if ib == 0xf8 && r.simple {
		if r.i >= len(r.b) || r.b[r.i] < 32 {
			return cborVal{}, errors.New("cbor-simple")
		}
		r.i++
		return cborVal{kind: kindSimple, uint: uint64(r.b[r.i-1])}, nil
	}
	if major > 5 {
		return cborVal{}, errors.New("cbor-unsupported")
	}
	n, err := r.length(ai)
	if err != nil {
		return cborVal{}, err
	}
	switch major {
	case 0:
		if n > maxSafe {
			return cborVal{}, errors.New("cbor-too-large")
		}
		return cborVal{kind: kindUint, uint: n}, nil
	case 1:
		if n >= maxSafe {
			return cborVal{}, errors.New("cbor-too-large")
		}
		return cborVal{kind: kindNint, uint: n}, nil
	case 2, 3:
		if n > r.strMax {
			return cborVal{}, errors.New("cbor-too-large")
		}
		if n > r.remaining() {
			return cborVal{}, errors.New("cbor-eof")
		}
		s, err := r.take(n)
		if err != nil {
			return cborVal{}, err
		}
		if major == 2 {
			return cborVal{kind: kindBstr, bstr: s}, nil
		}
		if !utf8.Valid(s) {
			return cborVal{}, errors.New("cbor-invalid-text")
		}
		return cborVal{kind: kindText, text: string(s)}, nil
	case 4:
		if n > maxElements {
			return cborVal{}, errors.New("cbor-too-large")
		}
		if n > r.remaining() {
			return cborVal{}, errors.New("cbor-eof")
		}
		arr := make([]cborVal, 0, int(n))
		for i := uint64(0); i < n; i++ {
			item, err := r.val(depth + 1)
			if err != nil {
				return cborVal{}, err
			}
			arr = append(arr, item)
		}
		return cborVal{kind: kindArr, arr: arr}, nil
	default:
		if n > maxElements {
			return cborVal{}, errors.New("cbor-too-large")
		}
		if n > r.remaining()/2 {
			return cborVal{}, errors.New("cbor-eof")
		}
		pairs := make([]cborPair, 0, int(n))
		seen := map[string]struct{}{}
		for i := uint64(0); i < n; i++ {
			key, err := r.val(depth + 1)
			if err != nil {
				return cborVal{}, err
			}
			val, err := r.val(depth + 1)
			if err != nil {
				return cborVal{}, err
			}
			id, err := encodeVal(key)
			if err != nil {
				return cborVal{}, err
			}
			if _, ok := seen[string(id)]; ok {
				return cborVal{}, errors.New("cbor-duplicate-key")
			}
			seen[string(id)] = struct{}{}
			pairs = append(pairs, cborPair{key: key, val: val})
		}
		return cborVal{kind: kindMap, pairs: pairs}, nil
	}
}

func (r *reader) length(ai byte) (uint64, error) {
	if ai < 24 {
		return uint64(ai), nil
	}
	switch ai {
	case 24:
		b, err := r.take(1)
		if err != nil {
			return 0, err
		}
		if b[0] < 24 {
			return 0, errors.New("cbor-non-deterministic")
		}
		return uint64(b[0]), nil
	case 25:
		b, err := r.take(2)
		if err != nil {
			return 0, err
		}
		v := uint64(binary.BigEndian.Uint16(b))
		if v < 256 {
			return 0, errors.New("cbor-non-deterministic")
		}
		return v, nil
	case 26:
		b, err := r.take(4)
		if err != nil {
			return 0, err
		}
		v := uint64(binary.BigEndian.Uint32(b))
		if v < 65536 {
			return 0, errors.New("cbor-non-deterministic")
		}
		return v, nil
	case 27:
		b, err := r.take(8)
		if err != nil {
			return 0, err
		}
		v := binary.BigEndian.Uint64(b)
		if v < 0x100000000 {
			return 0, errors.New("cbor-non-deterministic")
		}
		return v, nil
	default:
		return 0, errors.New("cbor-indefinite")
	}
}

func (r *reader) remaining() uint64 {
	if r.i < 0 || r.i > len(r.b) {
		return 0
	}
	return uint64(len(r.b) - r.i)
}

func (r *reader) take(n uint64) ([]byte, error) {
	if n > r.remaining() {
		return nil, errors.New("cbor-eof")
	}
	s := r.b[r.i : r.i+int(n)]
	r.i += int(n)
	out := make([]byte, len(s))
	copy(out, s)
	return out, nil
}

func encodeVal(v cborVal) ([]byte, error) {
	switch v.kind {
	case kindUint:
		return encodeUint(0, v.uint), nil
	case kindNint:
		return encodeUint(1, v.uint), nil
	case kindBstr:
		return encodeBstr(v.bstr), nil
	case kindText:
		return encodeText(v.text), nil
	case kindBool:
		return encodeBool(v.tf), nil
	case kindNull:
		return encodeNull(), nil
	case kindSimple:
		return []byte{0xf8, byte(v.uint)}, nil
	case kindArr:
		parts := make([][]byte, len(v.arr))
		for i, item := range v.arr {
			enc, err := encodeVal(item)
			if err != nil {
				return nil, err
			}
			parts[i] = enc
		}
		return encodeArray(parts), nil
	case kindMap:
		kvs := make([][2][]byte, len(v.pairs))
		for i, p := range v.pairs {
			key, err := encodeVal(p.key)
			if err != nil {
				return nil, err
			}
			val, err := encodeVal(p.val)
			if err != nil {
				return nil, err
			}
			kvs[i] = [2][]byte{key, val}
		}
		return encodeMap(kvs), nil
	default:
		return nil, errors.New("cbor-unsupported")
	}
}

func truncatedMajor(major byte) []byte {
	out := make([]byte, 9)
	out[0] = major<<5 | 27
	binary.BigEndian.PutUint64(out[1:], 1<<32)
	return out
}

func noncanonicalOuterArray(cose []byte) ([]byte, error) {
	if len(cose) == 0 || cose[0] != 0x84 {
		return nil, errors.New("pq cose is not a canonical 4-array")
	}
	out := make([]byte, 0, len(cose)+1)
	out = append(out, 0x98, 0x04)
	out = append(out, cose[1:]...)
	return out, nil
}

func noncanonicalBstrLength(cose []byte) ([]byte, error) {
	if len(cose) == 0 || cose[0] != 0x84 {
		return nil, errors.New("pq cose is not a canonical 4-array")
	}
	i := 1
	var err error
	for n := 0; n < 3; n++ {
		i, err = skipItem(cose, i)
		if err != nil {
			return nil, err
		}
	}
	if i+3 > len(cose) || cose[i] != 0x59 {
		return nil, errors.New("signature length head is not the two-byte form")
	}
	out := make([]byte, 0, len(cose)+2)
	out = append(out, cose[:i]...)
	out = append(out, 0x5a, 0x00, 0x00, cose[i+1], cose[i+2])
	out = append(out, cose[i+3:]...)
	return out, nil
}

func skipItem(b []byte, i int) (int, error) {
	if i < 0 || i >= len(b) {
		return 0, errors.New("cbor-eof")
	}
	ib := b[i]
	i++
	if ib == 0xf4 || ib == 0xf5 || ib == 0xf6 {
		return i, nil
	}
	major := ib >> 5
	ai := ib & 31
	if major > 5 {
		return 0, errors.New("cbor-unsupported")
	}
	var n uint64
	switch {
	case ai < 24:
		n = uint64(ai)
	case ai == 24:
		if i >= len(b) {
			return 0, errors.New("cbor-eof")
		}
		n = uint64(b[i])
		i++
	case ai == 25:
		if i+2 > len(b) {
			return 0, errors.New("cbor-eof")
		}
		n = uint64(binary.BigEndian.Uint16(b[i:]))
		i += 2
	case ai == 26:
		if i+4 > len(b) {
			return 0, errors.New("cbor-eof")
		}
		n = uint64(binary.BigEndian.Uint32(b[i:]))
		i += 4
	case ai == 27:
		if i+8 > len(b) {
			return 0, errors.New("cbor-eof")
		}
		n = binary.BigEndian.Uint64(b[i:])
		i += 8
	default:
		return 0, errors.New("cbor-indefinite")
	}
	switch major {
	case 0, 1:
		return i, nil
	case 2, 3:
		if n > uint64(len(b)-i) {
			return 0, errors.New("cbor-eof")
		}
		return i + int(n), nil
	case 4:
		for k := uint64(0); k < n; k++ {
			var err error
			i, err = skipItem(b, i)
			if err != nil {
				return 0, err
			}
		}
		return i, nil
	default:
		for k := uint64(0); k < n; k++ {
			var err error
			i, err = skipItem(b, i)
			if err != nil {
				return 0, err
			}
			i, err = skipItem(b, i)
			if err != nil {
				return 0, err
			}
		}
		return i, nil
	}
}

func (v cborVal) asInt() int64 {
	if v.kind == kindUint {
		return int64(v.uint)
	}
	return -1 - int64(v.uint)
}

func mapInt(v cborVal, key int64) (cborVal, bool) {
	for _, p := range v.pairs {
		if (p.key.kind == kindUint || p.key.kind == kindNint) && p.key.asInt() == key {
			return p.val, true
		}
	}
	return cborVal{}, false
}

func mapText(v cborVal, key string) (cborVal, bool) {
	for _, p := range v.pairs {
		if p.key.kind == kindText && p.key.text == key {
			return p.val, true
		}
	}
	return cborVal{}, false
}
