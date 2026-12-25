package dhtitem

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"
)

const (
	copies     = 8               // nodes that keep an item
	parallel   = 8               // queries of a search at a time
	maxQueries = 256             // of a search: nodes can name others without end
	settle     = time.Second     // for a newer item, after the first one
	resolve    = 3 * time.Second // for the names of bootstrap nodes

	unknownMethod = 204
	argTarget     = "target"
)

// StaleError reports that the network has an item that the one to put would
// not replace. Seq is its number: sign again with a higher one.
type StaleError struct{ Seq int64 }

func (e *StaleError) Error() string {
	return "dhtitem: the network has an item with sequence number " + strconv.FormatInt(e.Seq, 10)
}

// candidate is a node of a search. Its state goes from fresh over asked to
// answered or gone.
type candidate struct {
	token  []byte
	addr   netip.AddrPort
	id     ID
	named  bool // the ID is known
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

// search walks to the nodes closest to the place of an item.
type search struct {
	c      *Client
	key    ed25519.PublicKey
	salt   []byte
	list   []*candidate // the closest first, those without an ID last
	ips    map[netip.Addr]bool
	item   *Item
	target ID
	rests  map[netip.AddrPort]bool // nodes to leave alone
	heard  bool                    // any node answered
}

type outcome struct {
	from *candidate
	r    dict
	err  error
}

// Get returns the newest item under key and salt that the nodes closest to it
// have. It returns early, a second after the first one was found.
func (c *Client) Get(ctx context.Context, key ed25519.PublicKey, salt []byte) (Item, error) {
	s, err := c.search(ctx, key, salt, settle)
	if err != nil {
		return Item{}, err
	}
	return s.result()
}

// Put stores it at the nodes closest to its place and returns how many took
// it, at most eight. One is enough for others to find it, more last longer.
// An item that is already there, unchanged, stays for another two hours; one
// that this client stored at eight nodes less than an hour ago is not sent
// again. Renewal says when to repeat the call. If
// the network has a newer one, or another with the same number, the error is
// a *StaleError and nothing is stored.
func (c *Client) Put(ctx context.Context, it Item) (int, error) {
	if err := it.Verify(); err != nil {
		return 0, err
	}
	if c.fresh(it) {
		return copies, nil
	}
	s, err := c.search(ctx, it.Key, it.Salt, 0)
	if err != nil {
		return 0, err
	}
	if o := s.item; o != nil && (o.Seq > it.Seq || o.Seq == it.Seq && !bytes.Equal(o.Value, it.Value)) {
		return 0, &StaleError{Seq: o.Seq}
	}
	closest := s.closest()
	errs := make([]error, len(closest))
	var wg sync.WaitGroup
	for i, n := range closest {
		wg.Go(func() {
			args := dict{"token": n.token, "k": []byte(it.Key), "seq": it.Seq, "sig": it.Sig, "v": it.Value}
			if len(it.Salt) > 0 {
				args["salt"] = it.Salt
			}
			_, errs[i] = c.ask(ctx, n.addr, "put", args)
		})
	}
	wg.Wait()
	stored := 0
	for _, e := range errs {
		if e == nil {
			stored++
		}
	}
	if stored == 0 {
		return 0, errors.Join(errs...)
	}
	if stored == copies {
		c.noteStored(it)
	}
	return stored, nil
}

// search runs until the closest nodes have answered. With wait above zero it
// ends that long after the first item. After one that nobody answered, the
// next ones fail at once for a while, a minute at most.
func (c *Client) search(ctx context.Context, key ed25519.PublicKey, salt []byte, wait time.Duration) (*search, error) {
	if len(key) != ed25519.PublicKeySize || len(salt) > MaxSalt {
		return nil, ErrInvalid
	}
	if c.resting() {
		return nil, c.cause(ErrNoAnswer)
	}
	s := &search{c: c, key: key, salt: salt, target: Target(key, salt), ips: map[netip.Addr]bool{}}
	s.start(ctx)
	s.walk(ctx, wait)
	if err := context.Cause(ctx); err != nil && s.item == nil {
		return nil, err
	}
	if !s.heard {
		c.unheard()
		return nil, c.cause(ErrNoAnswer)
	}
	if ctx.Err() == nil {
		c.heard(s.list)
	}
	return s, nil
}

// start adds the nodes known already, and the bootstrap nodes to a few.
func (s *search) start(ctx context.Context) {
	s.rests = map[netip.AddrPort]bool{}
	s.c.mu.Lock()
	for a, until := range s.c.pace.silent {
		s.rests[a] = time.Now().Before(until)
	}
	for a, n := range s.c.known {
		s.add(a, n.id, !n.seen.IsZero())
	}
	s.c.mu.Unlock()
	if len(s.list) < copies {
		s.bootstrap(ctx)
	}
}

// walk asks node after node, several at a time.
func (s *search) walk(ctx context.Context, wait time.Duration) {
	ctx, cancel := context.WithCancel(ctx)
	results := make(chan outcome)
	running := 0
	defer func() {
		cancel()
		for range running {
			<-results
		}
	}()
	var settled <-chan time.Time
	for sent := 0; ; {
		for running < parallel && sent < maxQueries && ctx.Err() == nil {
			n := s.next()
			if n == nil {
				break
			}
			n.state = asked
			running++
			sent++
			go func() {
				r, err := s.c.find(ctx, n, s.target)
				results <- outcome{n, r, err}
			}()
		}
		if running == 0 {
			return
		}
		select {
		case o := <-results:
			running--
			s.take(o)
			if s.item != nil && wait > 0 && settled == nil {
				timer := time.NewTimer(wait)
				defer timer.Stop()
				settled = timer.C
			}
		case <-settled:
			return
		}
	}
}

// bootstrap adds the nodes of the configured names that resolve in time.
func (s *search) bootstrap(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, resolve)
	defer cancel()
	found := make([][]netip.AddrPort, len(s.c.names))
	var wg sync.WaitGroup
	for i, name := range s.c.names {
		wg.Go(func() {
			host, port, err := net.SplitHostPort(name)
			n, perr := strconv.ParseUint(port, 10, 16)
			if err != nil || perr != nil {
				return
			}
			addrs, err := s.c.lookup(ctx, host)
			if err != nil {
				return
			}
			for _, a := range addrs {
				found[i] = append(found[i], netip.AddrPortFrom(a.Unmap(), uint16(n)))
			}
		})
	}
	wg.Wait()
	for _, a := range slices.Concat(found...) {
		s.add(a, ID{}, false)
	}
}

// find asks for the item. A node that does not know such items still names
// nodes that are closer.
func (c *Client) find(ctx context.Context, n *candidate, target ID) (dict, error) {
	r, err := c.ask(ctx, n.addr, "get", dict{argTarget: target[:]})
	if e, ok := errors.AsType[*queryError](err); ok && e.code == unknownMethod {
		return c.ask(ctx, n.addr, "find_node", dict{argTarget: target[:]})
	}
	return r, err
}

// add takes one node for each address, so that one machine cannot pose as
// all the nodes around a place.
func (s *search) add(a netip.AddrPort, id ID, named bool) {
	if !usable(a) || s.ips[a.Addr()] || s.rests[a] || named && id == s.c.id {
		return
	}
	s.ips[a.Addr()] = true
	n := &candidate{addr: a, id: id, named: named}
	i, _ := slices.BinarySearchFunc(s.list, n, s.compare)
	s.list = slices.Insert(s.list, i, n)
}

func (s *search) compare(a, b *candidate) int {
	if a.named != b.named {
		if a.named {
			return -1
		}
		return 1
	}
	for i := range s.target {
		if x, y := a.id[i]^s.target[i], b.id[i]^s.target[i]; x != y {
			return int(x) - int(y)
		}
	}
	return 0
}

// next is the closest node still to ask, nil when enough closer ones have
// answered.
func (s *search) next() *candidate {
	near := 0
	for _, n := range s.list {
		switch {
		case n.state == fresh:
			return n
		case n.state == answered && n.token != nil:
			if near++; near == copies {
				return nil
			}
		}
	}
	return nil
}

// closest are the nodes that keep the item.
func (s *search) closest() []*candidate {
	var out []*candidate
	for _, n := range s.list {
		if n.state == answered && n.token != nil && len(out) < copies {
			out = append(out, n)
		}
	}
	return out
}

func (s *search) take(o outcome) {
	n := o.from
	if o.err != nil {
		_, refused := errors.AsType[*queryError](o.err)
		s.heard = s.heard || refused
		n.state = gone
		n.silent = errors.Is(o.err, errTimeout)
		return
	}
	s.heard = true
	n.state = answered
	if token := o.r.str("token"); len(token) > 0 {
		n.token = token
	}
	if id := ID(o.r.str("id")); !n.named || n.id != id {
		s.list = slices.DeleteFunc(s.list, func(m *candidate) bool { return m == n })
		n.id, n.named = id, true
		i, _ := slices.BinarySearchFunc(s.list, n, s.compare)
		s.list = slices.Insert(s.list, i, n)
	}
	s.offer(o.r)
	for b := range slices.Chunk(o.r.str("nodes"), compactNode) {
		if len(b) == compactNode {
			at := b[len(ID{}):]
			s.add(netip.AddrPortFrom(netip.AddrFrom4([4]byte(at)), binary.BigEndian.Uint16(at[net.IPv4len:])), ID(b), true)
		}
	}
}

// offer keeps the item of an answer if it is genuine and the newest.
func (s *search) offer(r dict) {
	seq, ok := r["seq"].(int64)
	value, isString := r["v"].([]byte)
	if !ok || !isString || s.item != nil && seq <= s.item.Seq {
		return
	}
	it := &Item{Key: s.key, Salt: s.salt, Value: value, Sig: r.str("sig"), Seq: seq}
	if it.Verify() == nil {
		s.item = it
	}
}

func (s *search) result() (Item, error) {
	if s.item == nil {
		return Item{}, ErrNotFound
	}
	it := *s.item
	it.Key, it.Salt = bytes.Clone(it.Key), bytes.Clone(it.Salt)
	return it, nil
}
