package dhtitem_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/djylb/dhtitem"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The test vectors of BEP 44.
func TestVectors(t *testing.T) {
	pub := unhex(t, "77ff84905a91936367c01360803104f92432fcd904a43511876df5cdf3e7e548")
	for _, v := range []struct{ salt, target, sig string }{
		{"", "4a533d47ec9c7d95b1ad75f576cffc641853b750", "305ac8aeb6c9c151fa120f120ea2cfb923564e11552d06a5d856091e5e853cff1260d3f39e4999684aa92eb73ffd136e6f4f3ecbfda0ce53a1608ecd7ae21f01"},
		{"foobar", "411eba73b6f087ca51a3795d9c8c938d365e32c1", "6834284b6b24c3204eb2fea824d82f88883a3d95e8b4a21b8c0ded553d17d17ddf9a8a7104b1258f30bed3787e6cb896fca78c58f8e03b5f18f14951a87d9a08"},
	} {
		it := dhtitem.Item{Key: pub, Salt: []byte(v.salt), Seq: 1, Value: []byte("Hello World!"), Sig: unhex(t, v.sig)}
		if err := it.Verify(); err != nil {
			t.Errorf("salt %q: %v", v.salt, err)
		}
		if got := dhtitem.Target(pub, it.Salt); hex.EncodeToString(got[:]) != v.target {
			t.Errorf("salt %q: target %x", v.salt, got)
		}
		it.Seq++
		if err := it.Verify(); !errors.Is(err, dhtitem.ErrInvalid) {
			t.Errorf("another number: %v", err)
		}
	}
}

func TestSignLimits(t *testing.T) {
	k := key(1)
	for _, c := range []struct {
		value, salt int
		seq         int64
		ok          bool
	}{
		{dhtitem.MaxValue, dhtitem.MaxSalt, 0, true},
		{dhtitem.MaxValue + 1, 0, 0, false},
		{0, dhtitem.MaxSalt + 1, 0, false},
		{0, 0, -1, false},
	} {
		it, err := dhtitem.Sign(k, bytes.Repeat([]byte{1}, c.salt), c.seq, make([]byte, c.value))
		if c.ok != (err == nil) || c.ok && it.Verify() != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
	if _, err := dhtitem.Sign(nil, nil, 0, nil); !errors.Is(err, dhtitem.ErrInvalid) {
		t.Errorf("no key: %v", err)
	}
}
