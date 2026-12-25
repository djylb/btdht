package dhtitem_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/dhtitem"
)

const (
	delay  = 40 * time.Millisecond // each way
	expiry = 2 * time.Hour
)

// swarm is a DHT in memory: a packet to a node is answered into the socket
// it came from.
type swarm struct {
	byAddr map[netip.AddrPort]*node
	nodes  []*node
	mu     sync.Mutex
	asked  int
}

type node struct {
	items map[dhtitem.ID]stored
	peers []*node
	id    dhtitem.ID
	addr  netip.AddrPort
	dead  bool // never answers
	old   bool // knows no items
	liar  bool // answers with a changed value
}

type stored struct {
	at    time.Time
	value []byte
	sig   []byte
	key   []byte
	seq   int64
}

func newSwarm(size int) *swarm {
	rnd := rand.New(rand.NewPCG(1, 2))
	s := &swarm{byAddr: map[netip.AddrPort]*node{}}
	for i := range size {
		n := &node{addr: netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}), 6881), items: map[dhtitem.ID]stored{}}
		for j := range n.id {
			n.id[j] = byte(rnd.Uint32())
		}
		s.nodes = append(s.nodes, n)
		s.byAddr[n.addr] = n
	}
	for _, n := range s.nodes {
		// The neighbourhood of the node and some far ones, as a routing
		// table has them.
		n.peers = closest(s.nodes, n.id, 20)
		for range 20 {
			n.peers = append(n.peers, s.nodes[rnd.IntN(size)])
		}
	}
	return s
}

func closest(nodes []*node, to dhtitem.ID, count int) []*node {
	distance := func(n *node) []byte {
		d := make([]byte, len(to))
		for i := range d {
			d[i] = n.id[i] ^ to[i]
		}
		return d
	}
	out := slices.Clone(nodes)
	slices.SortFunc(out, func(a, b *node) int { return bytes.Compare(distance(a), distance(b)) })
	return out[:min(count, len(out))]
}

func str[T []byte | string](s T) string { return strconv.Itoa(len(s)) + ":" + string(s) }

// arg finds a string or number of a query. The keys are looked for as text,
// which the random bytes of these tests do not contain.
func arg(packet, key string) string {
	_, rest, ok := strings.Cut(packet, str(key))
	if !ok {
		return ""
	}
	if number, isNumber := strings.CutPrefix(rest, "i"); isNumber {
		number, _, _ = strings.Cut(number, "e")
		return number
	}
	size, rest, _ := strings.Cut(rest, ":")
	n, err := strconv.Atoi(size)
	if err != nil || n > len(rest) {
		return ""
	}
	return rest[:n]
}

func (s *swarm) answer(n *node, packet string) string {
	refuse := func(code string) string { return "d1:eli" + code + "e3:badee1:t" }
	r := map[string]string{"id": str(n.id[:])}
	method := arg(packet, "q")
	switch {
	case !strings.Contains(packet, "2:roi1e"):
		return refuse("203")
	case n.old && method != "find_node":
		return refuse("204")
	case method == "put":
		key, salt, value := arg(packet, "k"), arg(packet, "salt"), arg(packet, "v")
		seq, _ := strconv.ParseInt(arg(packet, "seq"), 10, 64)
		target := dhtitem.ID(sha1.Sum([]byte(key + salt)))
		if arg(packet, "token") != "of "+n.addr.String() {
			return refuse("203")
		}
		if old := n.items[target]; seq < old.seq {
			return refuse("302")
		}
		n.items[target] = stored{at: time.Now(), key: []byte(key), sig: []byte(arg(packet, "sig")), value: []byte(value), seq: seq}
	default:
		target := dhtitem.ID([]byte(arg(packet, "target")))
		var peers []byte
		for _, p := range closest(n.peers, target, 8) {
			ip := p.addr.Addr().As4()
			peers = append(append(append(peers, p.id[:]...), ip[:]...), binary.BigEndian.AppendUint16(nil, p.addr.Port())...)
		}
		r["nodes"] = str(peers)
		if method != "get" {
			break
		}
		r["token"] = str("of " + n.addr.String())
		if it, ok := n.items[target]; ok && time.Since(it.at) < expiry {
			r["seq"] = "i" + strconv.FormatInt(it.seq, 10) + "e"
			if have, err := strconv.ParseInt(arg(packet, "seq"), 10, 64); err != nil || it.seq > have {
				if n.liar {
					it.value = append([]byte("not "), it.value...)
				}
				r["k"], r["sig"], r["v"] = str(it.key), str(it.sig), str(it.value)
			}
		}
	}
	out := "d1:rd"
	for _, k := range []string{"id", "k", "nodes", "seq", "sig", "token", "v"} {
		if r[k] != "" {
			out += str(k) + r[k]
		}
	}
	return out + "e1:t"
}

// socket is a net.PacketConn whose other side is the swarm.
type socket struct {
	net.PacketConn // nil: only the methods below are called
	swarm          *swarm
	in             chan packet
	closed         chan struct{}
}

type packet struct {
	from netip.AddrPort
	b    []byte
}

func (s *swarm) socket() *socket {
	return &socket{swarm: s, in: make(chan packet, 1000), closed: make(chan struct{})}
}

func (c *socket) WriteTo(b []byte, to net.Addr) (int, error) {
	at := to.(*net.UDPAddr).AddrPort()
	c.swarm.mu.Lock()
	defer c.swarm.mu.Unlock()
	c.swarm.asked++
	n := c.swarm.byAddr[at]
	if n == nil || n.dead {
		return len(b), nil
	}
	q := string(b)
	reply := c.swarm.answer(n, q) + str(arg(q, "t")) + "1:y1:"
	if strings.HasPrefix(reply, "d1:e") {
		reply += "ee"
	} else {
		reply += "re"
	}
	time.AfterFunc(2*delay, func() {
		c.in <- packet{at, []byte("d1:y1:qe")} // a query, to be ignored
		c.in <- packet{at, []byte(reply)}
	})
	return len(b), nil
}

func (c *socket) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case p := <-c.in:
		return copy(b, p.b), net.UDPAddrFromAddrPort(p.from), nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *socket) Close() error { close(c.closed); return nil }

// client starts a client that knows two nodes by name.
func (s *swarm) client(t *testing.T) *dhtitem.Client {
	t.Helper()
	c, err := dhtitem.New(dhtitem.Config{
		Conn: s.socket(), Bootstrap: []string{"a.example:6881", "b.example:6881", "gone.example:6881"},
		Lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			switch host {
			case "a.example":
				return []netip.Addr{s.nodes[0].addr.Addr()}, nil
			case "b.example":
				return []netip.Addr{s.nodes[1].addr.Addr()}, nil
			}
			return nil, os.ErrNotExist
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func (s *swarm) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.asked
}

func key(n byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize))
}

func sign(t *testing.T, k ed25519.PrivateKey, seq int64, value string) dhtitem.Item {
	t.Helper()
	it, err := dhtitem.Sign(k, []byte("s"), seq, []byte(value))
	if err != nil {
		t.Fatal(err)
	}
	return it
}

func TestPutAndGet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSwarm(600)
		for i, n := range s.nodes[2:] {
			n.dead, n.old = i%5 == 0, i%5 == 1
		}
		owner, other, k := s.client(t), s.client(t), key(1)
		pub := k.Public().(ed25519.PublicKey)
		if _, err := other.Get(t.Context(), pub, []byte("s")); !errors.Is(err, dhtitem.ErrNotFound) {
			t.Fatalf("before: %v", err)
		}
		it := sign(t, k, 5, "first")
		if n, err := owner.Put(t.Context(), it); err != nil || n != 8 {
			t.Fatalf("stored at %d, %v", n, err)
		}
		// It lies at the nodes closest to its place that can keep it.
		able := slices.DeleteFunc(slices.Clone(s.nodes), func(n *node) bool { return n.dead || n.old })
		for _, n := range closest(able, dhtitem.Target(pub, []byte("s")), 6) {
			if len(n.items) != 1 {
				t.Errorf("a node near the place has no item")
			}
		}
		got, err := other.Get(t.Context(), pub, []byte("s"))
		if err != nil || got.Seq != 5 || string(got.Value) != "first" || got.Verify() != nil {
			t.Fatalf("%+v, %v", got, err)
		}
		if _, err := other.Get(t.Context(), pub, nil); !errors.Is(err, dhtitem.ErrNotFound) {
			t.Errorf("another salt: %v", err)
		}

		var stale *dhtitem.StaleError
		for _, old := range []dhtitem.Item{sign(t, k, 4, "older"), sign(t, k, 5, "other")} {
			if _, err := owner.Put(t.Context(), old); !errors.As(err, &stale) || stale.Seq != 5 {
				t.Errorf("%s: %v", old.Value, err)
			}
		}
		time.Sleep(expiry - time.Minute)
		if _, err := owner.Put(t.Context(), it); err != nil {
			t.Errorf("again: %v", err)
		}
		time.Sleep(expiry - time.Minute)
		if _, err := other.Get(t.Context(), pub, []byte("s")); err != nil {
			t.Errorf("after the renewal: %v", err)
		}
		time.Sleep(2 * time.Minute)
		if _, err := other.Get(t.Context(), pub, []byte("s")); !errors.Is(err, dhtitem.ErrNotFound) {
			t.Errorf("after the end: %v", err)
		}
	})
}

func TestNewestGenuineItem(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSwarm(200)
		k := key(2)
		pub := k.Public().(ed25519.PublicKey)
		target := dhtitem.Target(pub, []byte("s"))
		for i, n := range closest(s.nodes, target, 8) {
			it := sign(t, k, int64(i), strconv.Itoa(i))
			n.items[target] = stored{at: time.Now(), key: it.Key, sig: it.Sig, value: it.Value, seq: it.Seq}
			n.liar = i == 7
		}
		if it, err := s.client(t).Get(t.Context(), pub, []byte("s")); err != nil || it.Seq != 6 || string(it.Value) != "6" {
			t.Errorf("%+v, %v", it, err)
		}
	})
}

func TestWatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSwarm(300)
		owner, k := s.client(t), key(3)
		pub := k.Public().(ed25519.PublicKey)
		w := s.client(t).Watch(pub, []byte("s"))
		if _, err := w.Poll(t.Context()); !errors.Is(err, dhtitem.ErrNotFound) {
			t.Fatal(err)
		}
		for seq := range int64(3) {
			if _, err := owner.Put(t.Context(), sign(t, k, seq, "x")); err != nil {
				t.Fatal(err)
			}
			before := s.count()
			if it, err := w.Poll(t.Context()); err != nil || it.Seq != seq {
				t.Fatalf("%d: %+v, %v", seq, it, err)
			}
			if _, err := w.Poll(t.Context()); !errors.Is(err, dhtitem.ErrNotFound) {
				t.Fatalf("the same again: %v", err)
			}
			if n := s.count() - before; n != 8 {
				t.Errorf("two polls took %d packets", n)
			}
		}
		// The nodes it asks go away: it finds the others.
		s.mu.Lock()
		for _, n := range closest(s.nodes, dhtitem.Target(pub, []byte("s")), 4) {
			n.dead = true
		}
		s.mu.Unlock()
		if _, err := owner.Put(t.Context(), sign(t, k, 9, "x")); err != nil {
			t.Fatal(err)
		}
		if it, err := w.Poll(t.Context()); err != nil || it.Seq != 9 {
			t.Errorf("after a loss: %+v, %v", it, err)
		}
	})
}

func TestKnownNodesReplaceBootstrap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSwarm(300)
		first := s.client(t)
		pub := key(4).Public().(ed25519.PublicKey)
		_, _ = first.Get(t.Context(), pub, nil)
		nodes := first.Nodes()
		if len(nodes) < 8 || len(nodes) > 200 {
			t.Fatalf("%d nodes", len(nodes))
		}
		c, err := dhtitem.New(dhtitem.Config{Conn: s.socket(), Nodes: nodes, Bootstrap: []string{}})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		if _, err := c.Get(t.Context(), pub, nil); !errors.Is(err, dhtitem.ErrNotFound) {
			t.Error(err)
		}
	})
}

func TestNoWayOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSwarm(20)
		for _, n := range s.nodes {
			n.dead = true
		}
		c, k := s.client(t), key(5)
		pub := k.Public().(ed25519.PublicKey)
		if _, err := c.Get(t.Context(), pub, nil); !errors.Is(err, dhtitem.ErrNoAnswer) {
			t.Errorf("silent network: %v", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := c.Get(ctx, pub, nil); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("deadline: %v", err)
		}
		done := make(chan error)
		go func() { _, err := c.Put(t.Context(), sign(t, k, 1, "x")); done <- err }()
		synctest.Wait()
		_ = c.Close()
		if err := <-done; !errors.Is(err, dhtitem.ErrClosed) {
			t.Errorf("closed: %v", err)
		}
	})
}

// A node that names ever closer nodes does not keep a search going for ever.
func TestEndlessNodes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSwarm(3000)
		pub := key(6).Public().(ed25519.PublicKey)
		target := dhtitem.Target(pub, nil)
		all := closest(s.nodes, target, len(s.nodes))
		for i, n := range all { // each knows only those a little closer
			n.peers = all[max(0, i-8):max(1, i)]
			n.old = true
		}
		_, err := s.client(t).Get(t.Context(), pub, nil)
		if !errors.Is(err, dhtitem.ErrNotFound) || s.count() > 2*256 {
			t.Errorf("%d packets, %v", s.count(), err)
		}
	})
}

func TestReplies(t *testing.T) {
	// Whatever a node sends, the client goes on.
	for _, reply := range []string{"", "i5e", "d", "de", "d1:t4:", "d1:t99999999999999999999:x", strings.Repeat("l", 3000), "d1:rde1:t0:1:y1:re"} {
		synctest.Test(t, func(t *testing.T) {
			s := newSwarm(30)
			sock := s.socket()
			c, err := dhtitem.New(dhtitem.Config{Conn: sock, Nodes: []netip.AddrPort{s.nodes[0].addr}, Bootstrap: []string{}})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			sock.in <- packet{s.nodes[0].addr, []byte(reply)}
			if n, err := c.Put(t.Context(), sign(t, key(7), 1, "x")); err != nil || n != 8 {
				t.Errorf("%.20q: %d, %v", reply, n, err)
			}
		})
	}
}
