package btdht

import (
	"bytes"
	"errors"
	"slices"
	"strconv"
)

// maxDepth is more nesting than any message of the protocol has.
const maxDepth = 16

var errBencode = errors.New("btdht: malformed bencoding")

// value is a decoded bencoded value: exactly one of its parts is set, by
// kind. raw is its encoding, as it came.
type value struct {
	dict dict
	raw  []byte
	str  []byte
	list []value
	num  int64
	kind byte // 'i', 'l', 'd' or 's'
}

type dict map[string]value

// Shorthands for the messages this package writes.
func text[T []byte | string](s T) value { return value{kind: 's', str: []byte(s)} }
func number(n int64) value              { return value{kind: 'i', num: n} }
func table(d dict) value                { return value{kind: 'd', dict: d} }
func encoded(raw []byte) value          { return value{raw: raw} }

func appendString[T []byte | string](b []byte, s T) []byte {
	b = strconv.AppendInt(b, int64(len(s)), 10)
	return append(append(b, ':'), s...)
}

// appendValue writes v. A value with only raw is written as it is.
func appendValue(b []byte, v value) []byte {
	switch v.kind {
	case 'i':
		return append(strconv.AppendInt(append(b, 'i'), v.num, 10), 'e')
	case 's':
		return appendString(b, v.str)
	case 'd':
		keys := make([]string, 0, len(v.dict))
		for k := range v.dict {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		b = append(b, 'd')
		for _, k := range keys {
			b = appendValue(appendString(b, k), v.dict[k])
		}
		return append(b, 'e')
	default:
		return append(b, v.raw...)
	}
}

// parseValue reads one value that fills b. Its parts are parts of b. A strict
// reading accepts only the one encoding that a value has: BEP 44 refuses
// items in another. Messages are read leniently, as others write them.
func parseValue(b []byte, strict bool) (value, error) {
	p := parser{b, strict}
	v, err := p.value(maxDepth)
	if err == nil && strict && len(p.b) > 0 {
		err = errBencode
	}
	return v, err
}

type parser struct {
	b      []byte
	strict bool
}

func (p *parser) value(depth int) (value, error) {
	if len(p.b) == 0 || depth == 0 {
		return value{}, errBencode
	}
	from := p.b
	v := value{kind: p.b[0]}
	var err error
	switch v.kind {
	case 'i':
		p.b = p.b[1:]
		v.num, err = p.number('e')
	case 'l':
		p.b = p.b[1:]
		v.list, err = p.list(depth)
	case 'd':
		p.b = p.b[1:]
		v.dict, err = p.dict(depth)
	default:
		v.kind = 's'
		v.str, err = p.string()
	}
	n := len(from) - len(p.b)
	v.raw = from[:n:n]
	return v, err
}

func (p *parser) list(depth int) ([]value, error) {
	var list []value
	for !p.end() {
		v, err := p.value(depth - 1)
		if err != nil {
			return nil, err
		}
		list = append(list, v)
	}
	return list, nil
}

func (p *parser) dict(depth int) (dict, error) {
	d := dict{}
	last := ""
	for !p.end() {
		k, err := p.string()
		if err != nil {
			return nil, err
		}
		key := string(k)
		if p.strict && len(d) > 0 && key <= last {
			return nil, errBencode
		}
		last = key
		if d[key], err = p.value(depth - 1); err != nil {
			return nil, err
		}
	}
	return d, nil
}

// end consumes the end of a list or dictionary if it is next.
func (p *parser) end() bool {
	if len(p.b) == 0 || p.b[0] != 'e' {
		return false
	}
	p.b = p.b[1:]
	return true
}

func (p *parser) number(until byte) (int64, error) {
	digits, rest, ok := bytes.Cut(p.b, []byte{until})
	if !ok {
		return 0, errBencode
	}
	n, err := strconv.ParseInt(string(digits), 10, 64)
	if err != nil || p.strict && strconv.FormatInt(n, 10) != string(digits) {
		return 0, errBencode
	}
	p.b = rest
	return n, nil
}

func (p *parser) string() ([]byte, error) {
	n, err := p.number(':')
	if err != nil || n < 0 || n > int64(len(p.b)) {
		return nil, errBencode
	}
	s := p.b[:n:n]
	p.b = p.b[n:]
	return s, nil
}
