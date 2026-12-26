package btdht

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"testing"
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
func TestItemVectors(t *testing.T) {
	pub := unhex(t, "77ff84905a91936367c01360803104f92432fcd904a43511876df5cdf3e7e548")
	for _, v := range []struct{ salt, target, sig string }{
		{"", "4a533d47ec9c7d95b1ad75f576cffc641853b750", "305ac8aeb6c9c151fa120f120ea2cfb923564e11552d06a5d856091e5e853cff1260d3f39e4999684aa92eb73ffd136e6f4f3ecbfda0ce53a1608ecd7ae21f01"},
		{"foobar", "411eba73b6f087ca51a3795d9c8c938d365e32c1", "6834284b6b24c3204eb2fea824d82f88883a3d95e8b4a21b8c0ded553d17d17ddf9a8a7104b1258f30bed3787e6cb896fca78c58f8e03b5f18f14951a87d9a08"},
	} {
		it := Item{Key: pub, Salt: []byte(v.salt), Seq: 1, Value: []byte("12:Hello World!"), Sig: unhex(t, v.sig)}
		if err := it.Verify(); err != nil {
			t.Errorf("salt %q: %v", v.salt, err)
		}
		if got := Target(pub, it.Salt); got.String() != v.target {
			t.Errorf("salt %q: target %v", v.salt, got)
		}
		it.Seq++
		if err := it.Verify(); !errors.Is(err, ErrInvalid) {
			t.Errorf("another number: %v", err)
		}
	}
	if got := ValueTarget([]byte("12:Hello World!")).String(); got != "e5f96f6f38320f0f33959cb4d3d656452117aadb" {
		t.Errorf("target of a value: %s", got)
	}
}

// The test vectors of BEP 42.
func TestIDVectors(t *testing.T) {
	for _, v := range []struct {
		addr   string
		prefix uint32
		last   byte
	}{
		{"124.31.75.21", 0x5fbfbf, 1},
		{"21.75.31.124", 0x5a3ce9, 86},
		{"65.23.51.170", 0xa5d432, 22},
		{"84.124.73.14", 0x1b0321, 65},
		{"43.213.53.83", 0xe56f6c, 90},
	} {
		if got := prefixFor(netip.MustParseAddr(v.addr), v.last) >> 11; got != v.prefix>>3 {
			t.Errorf("%s: %x", v.addr, got<<3)
		}
	}
	for _, s := range []string{"124.31.75.21", "2600:1234:5678:9abc::1"} {
		a := netip.MustParseAddr(s)
		id := idFor(a)
		if !id.fits(a) || id.fits(a.Next()) && a.Is4() {
			t.Errorf("%s: %v", s, id)
		}
		id[1] ^= 1
		if id.fits(a) {
			t.Errorf("%s: another ID fits", s)
		}
	}
}

func TestSignLimits(t *testing.T) {
	k := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	for _, c := range []struct {
		value []byte
		salt  int
		seq   int64
		ok    bool
	}{
		{Bytes(make([]byte, 996)), MaxSalt, 0, true},
		{[]byte("d1:ai-5e1:bl0:i0eee"), 0, 1, true},
		{Bytes(make([]byte, 997)), 0, 0, false},
		{Bytes(nil), MaxSalt + 1, 0, false},
		{Bytes(nil), 0, -1, false},
		{nil, 0, 0, false},
		{[]byte("hello"), 0, 0, false},
		{[]byte("d1:bi1e1:ai1ee"), 0, 0, false}, // keys not in order
		{[]byte("d1:ai1e1:ai1ee"), 0, 0, false},
		{[]byte("i01e"), 0, 0, false},
		{[]byte("i+1e"), 0, 0, false},
		{[]byte("1:ab"), 0, 0, false},
	} {
		it, err := Sign(k, bytes.Repeat([]byte{1}, c.salt), c.seq, c.value)
		if err == nil {
			err = it.Verify()
		}
		if c.ok != (err == nil) {
			t.Errorf("%.20q, %d, %d: %v", c.value, c.salt, c.seq, err)
		}
	}
	if _, err := Sign(nil, nil, 0, Bytes(nil)); !errors.Is(err, ErrInvalid) {
		t.Errorf("no key: %v", err)
	}
	if b, ok := ParseBytes(Bytes([]byte("abc"))); !ok || string(b) != "abc" {
		t.Errorf("%q, %v", b, ok)
	}
	if _, ok := ParseBytes([]byte("i1e")); ok {
		t.Error("a number is a string")
	}
}

func TestMessages(t *testing.T) {
	id := ID(bytes.Repeat([]byte{'x'}, 20))
	q := appendQuery("abcd", methodGet, id, dict{argTarget: text(id[:]), "seq": number(5)})
	want := "d1:ad2:id20:" + strings.Repeat("x", 20) + "3:seqi5e6:target20:" + strings.Repeat("x", 20) + "e1:q3:get2:roi1e1:t4:abcd1:y1:qe"
	if string(q) != want || !Match(q) {
		t.Errorf("%q", q)
	}
	if _, err := parseReply(q); err == nil {
		t.Error("a query is taken for an answer")
	}

	at := netip.MustParseAddrPort("[2600::1]:258")
	contact := appendEndpoint(bytes.Clone(id[:]), at)
	r, err := parseReply(append(append([]byte("d2:ip6:\x01\x02\x03\x04\x00\x051:rd2:id20:xxxxxxxxxxxxxxxxxxxx6:nodes639:"), contact...), "?e1:t2:ab1:y1:re"...))
	if err != nil || r.tid != "ab" || r.id != id || r.seen != netip.MustParseAddrPort("1.2.3.4:5") {
		t.Fatalf("%+v, %v", r, err)
	}
	if nodes := parseNodes(r.body["nodes6"].str, 16); len(nodes) != 1 || nodes[0] != (Node{at, id}) {
		t.Errorf("%v", nodes)
	}
	r, err = parseReply([]byte("d1:eli204e3:bade1:t1:a1:y1:ee"))
	if err != nil || r.code != codeUnknownMethod {
		t.Errorf("%+v, %v", r, err)
	}

	quic := binary.BigEndian.AppendUint64([]byte{'d'}, 1<<63)
	if Match(append(quic, make([]byte, 100)...)) || Match(nil) || Match([]byte("d1:e")) {
		t.Error("another packet matches")
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{"", "d", "de", "d1:t4:", "i5e", "d1:t99999999999999999999:x", strings.Repeat("l", 3000), "d1:rde1:t0:1:y1:re", "d1:eli204e3:bade1:t1:a1:y1:ee", "d2:ip6:1234561:rd2:id20:xxxxxxxxxxxxxxxxxxxx1:vi1ee1:t2:ab1:y1:re"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if r, err := parseReply(b); err == nil {
			_ = parseNodes(r.body["nodes"].str, 4)
			_ = parseNodes(r.body["nodes6"].str, 16)
		}
		v, err := parseValue(b, true)
		if err != nil {
			return
		}
		if !bytes.Equal(v.raw, b) {
			t.Errorf("%q read as %q", b, v.raw)
		}
		// What is accepted strictly has no other encoding.
		if v.kind != 'l' && !bytes.Equal(appendValue(nil, v), b) {
			t.Errorf("%q written as %q", b, appendValue(nil, v))
		}
	})
}
