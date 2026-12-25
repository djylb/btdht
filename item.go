package dhtitem

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha1" //nolint:gosec // the protocol places items by SHA-1
	"errors"
	"strconv"
)

// Limits of BEP 44.
const (
	// MaxValue is the longest value of an item. With its length prefix it
	// fills the 1000 bytes that every node has to accept.
	MaxValue = 996
	// MaxSalt is the longest salt.
	MaxSalt = 64
)

// ErrInvalid is an item that nodes would refuse: a wrong signature, a value
// or salt that is too long, or a negative sequence number.
var ErrInvalid = errors.New("dhtitem: invalid item")

// ID is a node ID, or the place of an item among them.
type ID [sha1.Size]byte

// Target is the place of the item with this key and salt.
func Target(key ed25519.PublicKey, salt []byte) ID {
	return sha1.Sum(append(bytes.Clone(key), salt...)) //nolint:gosec // the protocol places items by SHA-1
}

// Item is a signed value.
type Item struct {
	Key   ed25519.PublicKey
	Salt  []byte
	Value []byte
	Sig   []byte
	// Seq orders the items of a key and salt: nodes keep the highest.
	Seq int64
}

// Sign makes the item that holds value.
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
	return it.Seq >= 0 && len(it.Value) <= MaxValue && len(it.Salt) <= MaxSalt
}

// signed is what the signature covers.
func (it *Item) signed() []byte {
	var b []byte
	if len(it.Salt) > 0 {
		b = appendString(append(b, "4:salt"...), it.Salt)
	}
	b = strconv.AppendInt(append(b, "3:seqi"...), it.Seq, 10)
	return appendString(append(b, "e1:v"...), it.Value)
}
