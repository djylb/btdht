package btdht

import (
	"cmp"
	"context"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"
)

const (
	maxKnown  = 200             // nodes remembered of a network
	maxPlaces = 64              // places whose closest nodes are remembered
	maxSilent = 4096            // silent nodes remembered
	silence   = time.Hour       // for a node that did not answer while others did
	pauseLow  = 5 * time.Second // after a search that nobody answered, doubling
	pauseHigh = time.Minute
	resolving = 3 * time.Second  // for the names of bootstrap nodes
	confirm   = 3                // nodes that must agree on our address
	fewNodes  = 2 * closestNodes // call for the bootstrap nodes
	failures  = 2 * parallel     // at the start of a search, with no answer, too
)

// network is the DHT of one family: what is known of its nodes. It knows
// nothing of the other one.
type network struct {
	resume    time.Time // no search before, after one without an answer
	wire      *wire
	family    *family
	lookupIP  func(ctx context.Context, host string) ([]netip.Addr, error)
	known     map[netip.AddrPort]contact
	silent    map[netip.AddrPort]quiet
	places    map[ID]place
	kept      map[ID]kept
	bootstrap []string
	pause     time.Duration
	index     int
	mu        sync.Mutex // for all that changes
	id        ID
	idFor     netip.Addr // the address that id fits, if any
}

// contact is a node that answered, or that an earlier run knew.
type contact struct {
	seen time.Time
	id   ID
}

// quiet is a node that is left alone for a while. Many nodes do not know the
// queries for items and answer nothing to them: that says nothing about the
// other queries.
type quiet struct {
	until time.Time
	items bool // only for items
}

// place remembers the nodes closest to a target that was searched for, since
// the next search for it begins there.
type place struct {
	used  time.Time
	nodes []Node
}

// self returns the ID to use. It fits the address of this node (BEP 42) once
// some nodes agree on that.
func (n *network) self() ID {
	seen := n.wire.external(n.index)
	n.mu.Lock()
	defer n.mu.Unlock()
	// A NAT may show another port to each node. Only the address counts.
	agree := map[netip.Addr]int{}
	best := n.idFor
	for _, e := range seen {
		a := e.Addr.Addr()
		if agree[a] += e.Nodes; agree[a] > agree[best] {
			best = a
		}
	}
	if best != n.idFor && agree[best] >= confirm {
		n.id, n.idFor = idFor(best), best
	}
	return n.id
}

func (n *network) ask(ctx context.Context, to netip.AddrPort, method string, args dict) (reply, error) {
	return n.wire.ask(ctx, to, method, n.self(), args)
}

// start returns where a search begins: the nodes that were closest to the
// target last time, and those known.
func (n *network) start(target ID, items bool) []Node {
	n.mu.Lock()
	defer n.mu.Unlock()
	nodes := slices.Clone(n.places[target].nodes)
	for a, c := range n.known {
		nodes = append(nodes, Node{a, c.id})
	}
	return slices.DeleteFunc(nodes, func(c Node) bool { return n.rests(c.Addr, items) })
}

// rests reports whether a node is to be left alone. The caller holds n.mu.
func (n *network) rests(a netip.AddrPort, items bool) bool {
	q, ok := n.silent[a]
	return ok && (items || !q.items) && time.Now().Before(q.until)
}

func (n *network) resting(a netip.AddrPort, items bool) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.rests(a, items)
}

// resolve returns the addresses of the bootstrap nodes that are found in
// time.
func (n *network) resolve(ctx context.Context) []netip.AddrPort {
	ctx, cancel := context.WithTimeout(ctx, resolving)
	defer cancel()
	found := make([][]netip.AddrPort, len(n.bootstrap))
	var wg sync.WaitGroup
	for i, name := range n.bootstrap {
		wg.Go(func() {
			host, port, err := net.SplitHostPort(name)
			p, perr := strconv.ParseUint(port, 10, 16)
			if err != nil || perr != nil {
				return
			}
			addrs, _ := n.lookupIP(ctx, host)
			for _, a := range addrs {
				if at := netip.AddrPortFrom(a.Unmap(), uint16(p)); n.family.usable(at) && !n.resting(at, false) {
					found[i] = append(found[i], at)
				}
			}
		})
	}
	wg.Wait()
	return slices.Concat(found...)
}

// paused reports whether a search has to wait, since the last ones found no
// network.
func (n *network) paused() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return time.Now().Before(n.resume)
}

// unheard notes a search that no node answered.
func (n *network) unheard() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.pause = min(max(2*n.pause, pauseLow), pauseHigh)
	n.resume = time.Now().Add(n.pause)
}

// learn notes what a search found out about nodes. It is called only when
// some answered: only then does the silence of the others mean anything. The
// closest ones are known only after a complete search.
func (n *network) learn(s *search, complete bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.pause = 0
	now := time.Now()
	for _, c := range s.list {
		switch {
		case c.silent:
			n.silent[c.Addr] = quiet{now.Add(silence), s.items && !c.guide}
			if !s.items || c.guide {
				delete(n.known, c.Addr)
			}
		case c.state == answered && !c.guide:
			n.known[c.Addr] = contact{now, c.ID}
		}
	}
	evict(n.known, maxKnown, func(a netip.AddrPort, c contact) time.Time {
		if !c.id.fits(a.Addr()) {
			return c.seen.Add(-silence) // goes before one that keeps to the rule
		}
		return c.seen
	})
	if complete {
		n.places[s.target] = place{now, nodesOf(s.closest())}
	}
	evict(n.places, maxPlaces, func(_ ID, p place) time.Time { return p.used })
	for a, q := range n.silent {
		if !now.Before(q.until) {
			delete(n.silent, a)
		}
	}
	evict(n.silent, maxSilent, func(_ netip.AddrPort, q quiet) time.Time { return q.until })
}

// evict removes the oldest entries of m above limit.
func evict[K comparable, V any](m map[K]V, limit int, age func(K, V) time.Time) {
	over := len(m) - limit
	if over <= 0 {
		return
	}
	type entry struct {
		at  time.Time
		key K
	}
	all := make([]entry, 0, len(m))
	for k, v := range m {
		all = append(all, entry{age(k, v), k})
	}
	slices.SortFunc(all, func(a, b entry) int { return a.at.Compare(b.at) })
	for _, e := range all[:over] {
		delete(m, e.key)
	}
}

// remembered returns the known nodes, the latest first.
func (n *network) remembered() []Node {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]Node, 0, len(n.known))
	for a, c := range n.known {
		out = append(out, Node{a, c.id})
	}
	slices.SortFunc(out, func(a, b Node) int {
		return cmp.Or(n.known[b.Addr].seen.Compare(n.known[a.Addr].seen), a.Addr.Compare(b.Addr))
	})
	return out
}
