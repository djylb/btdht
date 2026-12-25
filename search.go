package btdht

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
)

const (
	closestNodes = 8   // that keep an item, or know the peers of a torrent
	parallel     = 4   // queries of a search at a time
	maxQueries   = 128 // of a search: nodes can name others without end
)

// ErrNoAnswer means that no node answered, bootstrap nodes aside: there is no
// way to the internet, the network drops UDP, or its name server gives wrong
// addresses for the bootstrap nodes.
var ErrNoAnswer = errors.New("btdht: no node answered")

// goal is what a search asks of the nodes on its way to a target.
type goal struct {
	args   dict // besides the target
	got    func(reply)
	method string
	key    string // of the target among the arguments
	target ID
	items  bool // many nodes do not know the method
	tokens bool // only nodes that gave a token count as found
}

// search walks to the nodes closest to a target, in one network.
type search struct {
	goal
	n      *network
	sites  map[netip.Prefix]bool
	list   []*candidate // the closest first, the bootstrap nodes last
	heard  bool         // any node answered
	guided bool         // the bootstrap nodes were added
	joined bool         // a node answered that is no bootstrap node
	failed int          // queries without an answer
}

// candidate is a node of a search. Its state goes from fresh over asked to
// answered or gone.
type candidate struct {
	token []byte
	seq   *int64 // of the item it has
	Node
	guide  bool // a bootstrap node: it names nodes and takes no other part
	silent bool // it did not answer in time
	state  state
}

type state uint8

const (
	fresh state = iota
	asked
	answered
	gone
)

type outcome struct {
	err  error
	from *candidate
	r    reply
}

// search runs until the closest nodes have answered, and calls got with each
// answer. After one that nobody answered, the next ones fail at once for a
// while, a minute at most.
func (n *network) search(ctx context.Context, g goal) (*search, error) {
	if n.paused() {
		return nil, ErrNoAnswer
	}
	s := &search{goal: g, n: n, sites: map[netip.Prefix]bool{}}
	for _, c := range n.start(g.target, g.items) {
		s.add(c)
	}
	s.walk(ctx)
	ended := ctx.Err() != nil || n.wire.cause(nil) != nil
	if s.joined {
		n.learn(s, !ended) // a search that found enough early taught something too
	}
	if ctx.Err() != nil {
		return s, context.Cause(ctx)
	}
	if err := n.wire.cause(nil); err != nil {
		return s, err
	}
	if !s.joined {
		n.unheard()
		return s, ErrNoAnswer
	}
	return s, nil
}

// walk asks node after node, several at a time.
func (s *search) walk(ctx context.Context) {
	results := make(chan outcome)
	for running, sent := 0, 0; ; running-- {
		if !s.guided && !s.heard && (len(s.list) < fewNodes || s.failed >= failures) {
			s.guide(ctx)
		}
		for running < parallel && sent < maxQueries && ctx.Err() == nil {
			c := s.next()
			if c == nil {
				break
			}
			c.state = asked
			running++
			sent++
			go func() {
				r, err := s.query(ctx, c)
				results <- outcome{err, c, r}
			}()
		}
		if running == 0 {
			return
		}
		s.take(<-results)
	}
}

// guide adds the bootstrap nodes.
func (s *search) guide(ctx context.Context) {
	s.guided = true
	for _, a := range s.n.resolve(ctx) {
		if s.enter(a) {
			s.insert(&candidate{Node: Node{Addr: a}, guide: true})
		}
	}
}

// query asks one node. A bootstrap node may know no more than how to find
// nodes.
func (s *search) query(ctx context.Context, c *candidate) (reply, error) {
	if c.guide {
		return s.n.ask(ctx, c.Addr, methodFindNode, dict{argTarget: text(s.target[:])})
	}
	args := dict{s.key: text(s.target[:])}
	maps.Copy(args, s.args)
	return s.n.ask(ctx, c.Addr, s.method, args)
}

// enter reports whether a node may take part: one for each site, so that one
// machine cannot pose as all the nodes around a target.
func (s *search) enter(a netip.AddrPort) bool {
	if !s.n.family.usable(a) {
		return false
	}
	site := s.n.family.siteOf(a.Addr())
	if s.sites[site] {
		return false
	}
	s.sites[site] = true
	return true
}

func (s *search) add(c Node) {
	if s.enter(c.Addr) {
		s.insert(&candidate{Node: c})
	}
}

func (s *search) insert(c *candidate) {
	i, _ := slices.BinarySearchFunc(s.list, c, func(a, b *candidate) int {
		switch {
		case a.guide == b.guide:
			return s.target.compare(a.ID, b.ID)
		case a.guide:
			return 1
		default:
			return -1
		}
	})
	s.list = slices.Insert(s.list, i, c)
}

// next is the closest node still to ask, nil when enough closer ones have
// answered. While none has, the bootstrap nodes come first.
func (s *search) next() *candidate {
	if s.guided && !s.heard {
		if i := slices.IndexFunc(s.list, func(c *candidate) bool { return c.guide && c.state == fresh }); i >= 0 {
			return s.list[i]
		}
	}
	near := 0
	for _, c := range s.list {
		if c.state == fresh {
			return c
		}
		if s.counts(c) {
			if near++; near == closestNodes {
				return nil
			}
		}
	}
	return nil
}

func (s *search) counts(c *candidate) bool {
	return c.state == answered && !c.guide && (c.token != nil || !s.tokens)
}

// closest are the nodes found, eight at most.
func (s *search) closest() []*candidate {
	var out []*candidate
	for _, c := range s.list {
		if s.counts(c) && len(out) < closestNodes {
			out = append(out, c)
		}
	}
	return out
}

func nodesOf(list []*candidate) []Node {
	out := make([]Node, len(list))
	for i, c := range list {
		out[i] = c.Node
	}
	return out
}

func (s *search) take(o outcome) {
	c := o.from
	if o.err != nil {
		_, refused := errors.AsType[*refusal](o.err)
		s.heard = s.heard || refused
		s.joined = s.joined || refused && !c.guide
		s.failed++
		c.state, c.silent = gone, errors.Is(o.err, errTimeout)
		return
	}
	s.heard = true
	s.joined = s.joined || !c.guide
	c.state = answered
	if t := o.r.body[argToken].str; len(t) > 0 {
		c.token = t
	}
	if q, ok := o.r.body[argSeq]; ok && q.kind == 'i' {
		c.seq = &q.num
	}
	if !c.guide && c.ID != o.r.id {
		s.list = slices.DeleteFunc(s.list, func(m *candidate) bool { return m == c })
		c.ID = o.r.id
		s.insert(c)
	}
	for _, m := range parseNodes(o.r.body[s.n.family.nodes].str, s.n.family.addrLen) {
		if !s.n.resting(m.Addr, s.items) {
			s.add(m)
		}
	}
	if s.got != nil && !c.guide {
		s.got(o.r)
	}
}
