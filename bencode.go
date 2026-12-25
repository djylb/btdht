package dhtitem

import (
	"bytes"
	"errors"
	"slices"
	"strconv"
)

// maxDepth is more nesting than any message of the protocol has.
const maxDepth = 8

var errBencode = errors.New("dhtitem: malformed bencoding")

// dict is a decoded dictionary. Its values are int64, []byte, []any or dict.
type dict map[string]any

func (d dict) str(key string) []byte {
	b, _ := d[key].([]byte)
	return b
}

func (d dict) dict(key string) dict {
	v, _ := d[key].(dict)
	return v
}

func appendString[T []byte | string](b []byte, s T) []byte {
	b = strconv.AppendInt(b, int64(len(s)), 10)
	return append(append(b, ':'), s...)
}

// appendDict writes d, whose values are int64, []byte or dict, with its keys
// in order.
func appendDict(b []byte, d dict) []byte {
	keys := make([]string, 0, len(d))
	for k := range d {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	b = append(b, 'd')
	for _, k := range keys {
		b = appendString(b, k)
		switch v := d[k].(type) {
		case int64:
			b = append(strconv.AppendInt(append(b, 'i'), v, 10), 'e')
		case []byte:
			b = appendString(b, v)
		case dict:
			b = appendDict(b, v)
		}
	}
	return append(b, 'e')
}

// parseDict reads a message. Its strings are parts of b.
func parseDict(b []byte) (dict, error) {
	p := parser{b}
	v, err := p.value(maxDepth)
	if err != nil {
		return nil, err
	}
	d, ok := v.(dict)
	if !ok {
		return nil, errBencode
	}
	return d, nil
}

type parser struct{ b []byte }

func (p *parser) value(depth int) (any, error) {
	if len(p.b) == 0 || depth == 0 {
		return nil, errBencode
	}
	switch p.b[0] {
	case 'i':
		p.b = p.b[1:]
		return p.number('e')
	case 'l':
		p.b = p.b[1:]
		list := []any{}
		for !p.end() {
			v, err := p.value(depth - 1)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
		return list, nil
	case 'd':
		p.b = p.b[1:]
		d := dict{}
		for !p.end() {
			k, err := p.string()
			if err != nil {
				return nil, err
			}
			if d[string(k)], err = p.value(depth - 1); err != nil {
				return nil, err
			}
		}
		return d, nil
	default:
		return p.string()
	}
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
	if err != nil {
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
