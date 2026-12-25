package btdht

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	oneWay = 40 * time.Millisecond
	expiry = 2 * time.Hour
)

// swarm is the DHT of both families in memory. A packet to a node is
// answered into the socket it came from.
type swarm struct {
	byAddr map[netip.AddrPort]*fake
	nodes  [families][]*fake
	to     map[netip.AddrPort]int // packets by receiver
	mu     sync.Mutex
	sent   int
	cut    [families]bool // the way to this network is broken
}

// fake is a node.
type fake struct {
	items   map[ID]dict
	at      map[ID]time.Time
	peers   map[ID][]netip.AddrPort
	table   []*fake
	port    int // that it says it sees, 0 for the true one
	addr    netip.AddrPort
	id      ID
	dead    bool // never answers
	noItems bool // answers nothing to queries about items, as many do
	liar    bool // answers with a changed value
}

func newSwarm(four, six int) *swarm {
	rnd := rand.New(rand.NewPCG(1, 2))
	s := &swarm{byAddr: map[netip.AddrPort]*fake{}, to: map[netip.AddrPort]int{}}
	for f, size := range []int{four, six} {
		for i := range size {
			a := netip.AddrFrom4([4]byte{100, 1, byte(i >> 8), byte(i)})
			if f == 1 {
				a = netip.AddrFrom16([16]byte{0x26, 0, 1, 1, 0, 0, byte(i >> 8), byte(i), 15: 1})
			}
			n := &fake{addr: netip.AddrPortFrom(a, 6881), id: idFor(a), items: map[ID]dict{}, at: map[ID]time.Time{}, peers: map[ID][]netip.AddrPort{}}
			for j := range n.id {
				n.id[j] = byte(rnd.Uint32())
			}
			s.nodes[f] = append(s.nodes[f], n)
			s.byAddr[n.addr] = n
		}
		for _, n := range s.nodes[f] {
			// The neighbourhood of the node and some far ones, as a routing
			// table has them.
			n.table = closestOf(s.nodes[f], n.id, 20)
			for range 20 {
				if far := s.nodes[f][rnd.IntN(size)]; !slices.Contains(n.table, far) {
					n.table = append(n.table, far)
				}
			}
		}
	}
	return s
}

func closestOf(nodes []*fake, to ID, count int) []*fake {
	out := slices.Clone(nodes)
	slices.SortFunc(out, func(a, b *fake) int { return to.compare(a.id, b.id) })
	return out[:min(count, len(out))]
}

// each does f to every node of both families.
func (s *swarm) each(f func(i int, n *fake)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, nodes := range s.nodes {
		for i, n := range nodes {
			f(i, n)
		}
	}
}

func refuse(code int64) dict {
	return dict{"e": {raw: appendValue(append([]byte("l"), appendValue(nil, number(code))...), text("bade"))}, "y": text("e")}
}

// answer is what the node says to a query.
func (n *fake) answer(q dict, from netip.AddrPort) dict {
	args, method := q["a"].dict, string(q["q"].str)
	r := dict{"id": text(n.id[:])}
	if q["ro"].num != 1 || len(args["id"].str) != len(ID{}) {
		return refuse(203)
	}
	token := "of " + n.addr.String()
	switch method {
	case methodPing:
	case methodFindNode, methodGet, methodGetPeers:
		n.find(method, args, r)
		if method != methodFindNode {
			r[argToken] = text(token)
		}
	case methodPut, methodAnnounce:
		if string(args[argToken].str) != token {
			return refuse(203)
		}
		if method == methodAnnounce {
			at := netip.AddrPortFrom(from.Addr(), uint16(args["port"].num))
			if args["implied_port"].num == 1 {
				at = from
			}
			hash := ID(args[argHash].str)
			n.peers[hash] = append(n.peers[hash], at)
		} else if code := n.store(args); code != 0 {
			return refuse(code)
		}
	default:
		return refuse(codeUnknownMethod)
	}
	return dict{"r": table(r), "y": text("r")}
}

func (n *fake) find(method string, args, r dict) {
	key := argTarget
	if method == methodGetPeers {
		key = argHash
	}
	target := ID(args[key].str)
	var contacts []byte
	for _, p := range closestOf(n.table, target, closestNodes) {
		contacts = appendEndpoint(append(contacts, p.id[:]...), p.addr)
	}
	name := "nodes"
	if n.addr.Addr().Is6() {
		name = "nodes6"
	}
	r[name] = text(contacts)
	if peers := n.peers[target]; method == methodGetPeers && len(peers) > 0 {
		list := []byte("l")
		for _, p := range peers {
			list = appendString(list, appendEndpoint(nil, p))
		}
		r["values"] = encoded(append(list, 'e'))
	}
	it, ok := n.items[target]
	if method != methodGet || !ok || time.Since(n.at[target]) >= expiry {
		return
	}
	if seq, ok := it[argSeq]; ok {
		r[argSeq] = seq
		if have, ok := args[argSeq]; ok && seq.num <= have.num {
			return
		}
		r["k"], r["sig"] = it["k"], it["sig"]
	}
	r["v"] = it["v"]
	if n.liar {
		r["v"] = text("something else")
	}
}

func (n *fake) store(args dict) int64 {
	v := args["v"].raw
	key, signed := args["k"]
	if !signed {
		target := ValueTarget(v)
		n.items[target], n.at[target] = dict{"v": encoded(v)}, time.Now()
		return 0
	}
	it := Item{Key: key.str, Salt: args["salt"].str, Value: v, Sig: args["sig"].str, Seq: args[argSeq].num}
	target := Target(it.Key, it.Salt)
	old, ok := n.items[target]
	cas, named := args["cas"]
	switch {
	case it.Verify() != nil:
		return 206
	case ok && named && cas.num != old[argSeq].num:
		return codeOtherSeq
	case ok && it.Seq < old[argSeq].num:
		return codeLowerSeq
	}
	n.items[target], n.at[target] = dict{"k": key, "sig": args["sig"], argSeq: args[argSeq], "v": encoded(v)}, time.Now()
	return 0
}

// put lays an item at a node.
func (n *fake) put(it Item) {
	target := Target(it.Key, it.Salt)
	n.items[target] = dict{"k": text([]byte(it.Key)), "sig": text(it.Sig), argSeq: number(it.Seq), "v": encoded(it.Value)}
	n.at[target] = time.Now()
}

// pipe is a net.PacketConn whose other side is the swarm.
type pipe struct {
	net.PacketConn // nil: only the methods below are called
	swarm          *swarm
	in             chan packet
	closed         chan struct{}
	local          netip.AddrPort
}

type packet struct {
	b    []byte
	from netip.AddrPort
}

// The addresses that sockets are bound to.
const (
	dual  = "[::]:7000"
	only4 = "0.0.0.0:7000"
	only6 = "[2600:2::7]:7000"
)

// seenAt is where the nodes of a network see the clients.
func seenAt(f int) netip.AddrPort {
	return netip.MustParseAddrPort([families]string{"100.2.0.7:7000", "[2600:2::7]:7000"}[f])
}

func (s *swarm) pipe(local string) *pipe {
	return &pipe{swarm: s, in: make(chan packet, 10000), closed: make(chan struct{}), local: netip.MustParseAddrPort(local)}
}

func (c *pipe) LocalAddr() net.Addr { return net.UDPAddrFromAddrPort(c.local) }

func (c *pipe) WriteTo(b []byte, to net.Addr) (int, error) {
	udp, ok := to.(*net.UDPAddr)
	if !ok {
		return 0, os.ErrInvalid
	}
	at := udp.AddrPort()
	f := 0
	if at.Addr().Is6() {
		f = 1
	}
	s := c.swarm
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cut[f] {
		return 0, os.ErrPermission
	}
	s.sent++
	s.to[at]++
	n := s.byAddr[at]
	q, err := parseValue(slices.Clone(b), true)
	if n == nil || n.dead || err != nil {
		return len(b), nil
	}
	method := string(q.dict["q"].str)
	if n.noItems && (method == methodGet || method == methodPut) {
		return len(b), nil
	}
	from := seenAt(f)
	reply := n.answer(q.dict, from)
	if n.port != 0 {
		from = netip.AddrPortFrom(from.Addr(), uint16(n.port))
	}
	reply["t"], reply["ip"] = q.dict["t"], text(appendEndpoint(nil, from))
	time.AfterFunc(2*oneWay, func() {
		c.in <- packet{[]byte("d1:y1:qe"), at} // a query, to be ignored
		c.in <- packet{appendValue(nil, table(reply)), at}
	})
	return len(b), nil
}

func (c *pipe) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case p := <-c.in:
		return copy(b, p.b), net.UDPAddrFromAddrPort(p.from), nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *pipe) Close() error { close(c.closed); return nil }

// lookup knows a node of each network by name.
func (s *swarm) lookup(_ context.Context, host string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, nodes := range s.nodes {
		if len(nodes) > 0 && strings.HasPrefix(host, "a.") {
			out = append(out, nodes[0].addr.Addr())
		}
	}
	if out == nil {
		return nil, os.ErrNotExist
	}
	return out, nil
}

// join starts a client on sockets bound to local, one for both families if
// there is none.
func (s *swarm) join(t *testing.T, local ...string) *DHT {
	t.Helper()
	if local == nil {
		local = []string{dual}
	}
	c := Config{Lookup: s.lookup, Bootstrap: []string{"a.example:6881", "gone.example:6881", "bad"}}
	for _, a := range local {
		c.Conns = append(c.Conns, s.pipe(a))
	}
	d := New(c)
	t.Cleanup(func() { _ = d.Close() })
	return d
}

// count returns the packets sent since the last call.
func (s *swarm) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.sent
	s.sent = 0
	clear(s.to)
	return n
}

func testKey(n byte) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	binary.BigEndian.PutUint16(seed, uint16(n)+1)
	return ed25519.NewKeyFromSeed(seed)
}

func public(k ed25519.PrivateKey) ed25519.PublicKey {
	return ed25519.PublicKey(k[ed25519.SeedSize:])
}

func signed(t *testing.T, k ed25519.PrivateKey, seq int64, value string) Item {
	t.Helper()
	it, err := Sign(k, []byte("s"), seq, Bytes([]byte(value)))
	if err != nil {
		t.Fatal(err)
	}
	return it
}
