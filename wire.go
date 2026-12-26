package btdht

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"
)

const (
	queryTimeout = 1500 * time.Millisecond
	readPause    = 50 * time.Millisecond // after a failed read
	maxPacket    = 4096
)

var (
	// ErrClosed is returned by a closed DHT.
	ErrClosed = errors.New("btdht: closed")

	errTimeout  = errors.New("btdht: query timed out")
	errNoSocket = errors.New("btdht: no socket for this address")
)

// refusal is an error that a node answered.
type refusal struct{ code int64 }

func (e *refusal) Error() string {
	return "btdht: node refused with code " + strconv.FormatInt(e.code, 10)
}

// wire sends queries and brings each its answer. It serves both families, so
// that its limits are those of the program. Nothing happens before the first
// query: until then there is no goroutine and, unless it was given, no socket.
type wire struct {
	closed   chan struct{}
	slots    chan struct{}    // the queries in flight
	sockets  []*socket        // set by start
	given    []net.PacketConn // from the caller
	pending  map[string]*call // by transaction
	pace     pace
	families [families]family
	readers  sync.WaitGroup
	outside  [families]outside
	stats    Stats
	mu       sync.Mutex // for all of the above but the channels
	started  bool
	ended    bool
}

type socket struct {
	conn   net.PacketConn
	serves [families]bool
}

type call struct {
	answer chan reply // buffered: takes the one answer
	to     netip.AddrPort
}

func newWire(conns []net.PacketConn) *wire {
	return &wire{
		families: newFamilies(), given: conns,
		closed: make(chan struct{}), slots: make(chan struct{}, inFlight),
		pending: map[string]*call{}, pace: pace{sites: map[netip.Prefix]window{}},
	}
}

// start opens the sockets if there are none, and starts to read them.
func (w *wire) start(ctx context.Context) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ended {
		return ErrClosed
	}
	if w.started {
		return nil
	}
	if w.given == nil {
		var errs []error
		for i := range w.families {
			f := &w.families[i]
			c, err := new(net.ListenConfig).ListenPacket(ctx, f.network, f.local)
			if err != nil {
				errs = append(errs, err) // a system without IPv6, for example
				continue
			}
			w.given = append(w.given, c)
		}
		if w.given == nil {
			return errors.Join(errs...)
		}
	}
	for _, c := range w.given {
		s := &socket{conn: c, serves: w.served(c.LocalAddr())}
		w.sockets = append(w.sockets, s)
		w.readers.Go(func() { w.read(s) })
	}
	w.started = true
	return nil
}

// served tells from the local address of a socket which families it can
// serve. One that is bound to all addresses of IPv6 may serve IPv4 as well.
func (w *wire) served(local net.Addr) [families]bool {
	both := [families]bool{true, true}
	a, ok := local.(*net.UDPAddr)
	if !ok {
		return both
	}
	ip := a.AddrPort().Addr().Unmap()
	switch {
	case ip.Is4():
		return [families]bool{true, false}
	case ip.Is6() && !ip.IsUnspecified():
		return [families]bool{false, true}
	default:
		return both
	}
}

// has reports whether a socket serves the family.
func (w *wire) has(f int) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.ContainsFunc(w.sockets, func(s *socket) bool { return s.serves[f] })
}

func (w *wire) close() error {
	w.mu.Lock()
	w.ended = true
	conns := w.given
	w.mu.Unlock()
	close(w.closed)
	errs := make([]error, len(conns))
	for i, c := range conns {
		errs[i] = c.Close()
	}
	w.readers.Wait()
	return errors.Join(errs...)
}

func (w *wire) read(s *socket) {
	buf := make([]byte, maxPacket)
	for {
		n, from, err := s.conn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// Some systems report an unreachable node here.
			select {
			case <-w.closed:
				return
			case <-time.After(readPause):
			}
			continue
		}
		if a, ok := from.(*net.UDPAddr); ok {
			w.deliver(unmap(a.AddrPort()), slices.Clone(buf[:n]))
		}
	}
}

func unmap(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}

// deliver hands an answer to its query. Everything else is dropped and
// leaves nothing behind but a count.
func (w *wire) deliver(from netip.AddrPort, packet []byte) {
	r, err := parseReply(packet)
	w.mu.Lock()
	defer w.mu.Unlock()
	if err != nil {
		w.stats.Dropped++
		return
	}
	c := w.pending[r.tid]
	if c == nil || c.to != from {
		w.stats.Dropped++
		return
	}
	delete(w.pending, r.tid)
	c.answer <- r
}

func (w *wire) familyOf(a netip.Addr) int {
	if a.Is4() {
		return 0
	}
	return 1
}

// ask sends a query to a node and returns its answer.
func (w *wire) ask(ctx context.Context, to netip.AddrPort, method string, id ID, args dict) (reply, error) {
	f := w.familyOf(to.Addr())
	if err := w.admit(ctx, w.families[f].siteOf(to.Addr())); err != nil {
		return reply{}, err
	}
	defer func() { <-w.slots }()
	var random [4]byte
	_, _ = rand.Read(random[:]) // never fails
	tid := string(random[:])
	c := &call{answer: make(chan reply, 1), to: to}
	w.mu.Lock()
	w.pending[tid] = c
	w.mu.Unlock()
	defer func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.pending[tid] == c {
			delete(w.pending, tid)
		}
	}()
	if err := w.send(f, to, appendQuery(tid, method, id, args)); err != nil {
		return reply{}, w.cause(err)
	}
	w.count(&w.stats.Sent)
	timer := time.NewTimer(queryTimeout)
	defer timer.Stop()
	select {
	case r := <-c.answer:
		return r, w.answered(f, to.Addr(), r)
	case <-timer.C:
		w.count(&w.stats.TimedOut)
		return reply{}, errTimeout
	case <-ctx.Done():
		return reply{}, context.Cause(ctx)
	case <-w.closed:
		return reply{}, ErrClosed
	}
}

// send writes to the first socket that takes the packet.
func (w *wire) send(f int, to netip.AddrPort, packet []byte) error {
	w.mu.Lock()
	sockets := w.sockets
	w.mu.Unlock()
	err := errNoSocket
	for _, s := range sockets {
		if s.serves[f] {
			if _, err = s.conn.WriteTo(packet, net.UDPAddrFromAddrPort(to)); err == nil {
				return nil
			}
		}
	}
	return err
}

func (w *wire) answered(f int, from netip.Addr, r reply) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.stats.Answered++
	if r.code != 0 {
		w.stats.Refused++
	}
	if w.families[f].usable(r.seen) {
		w.outside[f].vote(w.families[f].siteOf(from), r.seen)
	}
	if r.code != 0 {
		return &refusal{r.code}
	}
	return nil
}

func (w *wire) count(n *uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	*n++
}

// cause is ErrClosed for any failure after the end.
func (w *wire) cause(err error) error {
	select {
	case <-w.closed:
		return ErrClosed
	default:
		return err
	}
}

// votes is how many nodes are remembered with what they said about the
// address of this one.
const votes = 32

// outside is the address of this node as others see it.
type outside struct{ said []vote } // the latest last

type vote struct {
	by netip.Prefix
	at netip.AddrPort
}

func (o *outside) vote(by netip.Prefix, at netip.AddrPort) {
	o.said = slices.DeleteFunc(o.said, func(v vote) bool { return v.by == by })
	if len(o.said) == votes {
		o.said = slices.Delete(o.said, 0, 1)
	}
	o.said = append(o.said, vote{by, at})
}

// External is an address that nodes saw this one at.
type External struct {
	Addr netip.AddrPort
	// Nodes is how many different nodes said so, of the last 32 that said
	// anything.
	Nodes int
}

func (o *outside) all() []External {
	n := map[netip.AddrPort]int{}
	for _, v := range o.said {
		n[v.at]++
	}
	out := make([]External, 0, len(n))
	for a, c := range n {
		out = append(out, External{a, c})
	}
	slices.SortFunc(out, func(a, b External) int { return cmp.Or(cmp.Compare(b.Nodes, a.Nodes), a.Addr.Compare(b.Addr)) })
	return out
}

func (w *wire) external(f int) []External {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.outside[f].all()
}
