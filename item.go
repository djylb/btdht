package btdht

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha1" //nolint:gosec // the protocol places items by SHA-1
	"errors"
	"slices"
	"strconv"
)

// Limits of BEP 44.
const (
	// MaxValue is the longest value, in its encoding. Bytes adds four to a
	// string of the longest kind, so that leaves 996.
	MaxValue = 1000
	// MaxSalt is the longest salt.
	MaxSalt = 64
)

// ErrInvalid is an item that nodes would refuse: a wrong signature, a value
// that is not bencoded or too long, a salt that is too long, or a negative
// sequence number. It is also an address that is none.
var ErrInvalid = errors.New("btdht: invalid argument")

// Bytes encodes b as the value of an item. Values may be anything that is
// bencoded; this is the simple case.
func Bytes(b []byte) []byte { return appendString(nil, b) }

// ParseBytes returns what Bytes encoded, and false for a value of another
// kind.
func ParseBytes(value []byte) ([]byte, bool) {
	v, err := parseValue(value, true)
	if err != nil || v.kind != 's' {
		return nil, false
	}
	return bytes.Clone(v.str), true
}

// Target is the place of the item with this key and salt.
func Target(key ed25519.PublicKey, salt []byte) ID {
	return sha1.Sum(slices.Concat(key, salt)) //nolint:gosec // see above
}

// ValueTarget is the place of an item without a key, which follows from its
// value.
func ValueTarget(value []byte) ID { return sha1.Sum(value) } //nolint:gosec // see above

// Item is a signed value.
type Item struct {
	Key  ed25519.PublicKey
	Salt []byte
	// Value is bencoded, see Bytes.
	Value []byte
	Sig   []byte
	// Seq orders the items of a key and salt: nodes keep the highest.
	Seq int64
}

// Sign makes the item that holds value, which is bencoded, see Bytes.
func Sign(key ed25519.PrivateKey, salt []byte, seq int64, value []byte) (Item, error) {
	it := Item{Salt: bytes.Clone(salt), Value: bytes.Clone(value), Seq: seq}
	if len(key) != ed25519.PrivateKeySize || !it.fits() {
		return Item{}, ErrInvalid
	}
	it.Sig = ed25519.Sign(key, it.signed())
	it.Key = bytes.Clone(key[ed25519.PrivateKeySize-ed25519.PublicKeySize:])
	return it, nil
}

// Verify returns nil or ErrInvalid.
func (it *Item) Verify() error {
	if len(it.Key) != ed25519.PublicKeySize || !it.fits() || !ed25519.Verify(it.Key, it.signed(), it.Sig) {
		return ErrInvalid
	}
	return nil
}

func (it *Item) fits() bool {
	return it.Seq >= 0 && len(it.Salt) <= MaxSalt && validValue(it.Value)
}

func validValue(b []byte) bool {
	_, err := parseValue(b, true)
	return err == nil && len(b) <= MaxValue
}

// signed is what the signature covers.
func (it *Item) signed() []byte {
	var b []byte
	if len(it.Salt) > 0 {
		b = appendString(append(b, "4:salt"...), it.Salt)
	}
	b = strconv.AppendInt(append(b, "3:seqi"...), it.Seq, 10)
	return append(append(b, "e1:v"...), it.Value...)
}
