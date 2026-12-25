package dhtitem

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
	maxNodes     = 200 // remembered
	compactNode  = len(ID{}) + net.IPv4len + 2
)

var (
	// ErrNotFound means that nodes answered and none has the item.
	ErrNotFound = errors.New("dhtitem: item not found")
	// ErrNoAnswer means that no node answered at all: there is no way to
	// the internet, or the network drops UDP.
	ErrNoAnswer = errors.New("dhtitem: no node answered")
	// ErrClosed is returned by a closed Client.
	ErrClosed = errors.New("dhtitem: client is closed")

	errNoConn  = errors.New("dhtitem: Config.Conn is nil")
	errTimeout = errors.New("dhtitem: query timed out")
)

// queryError is the refusal of a node.
type queryError struct{ code int64 }

func (e *queryError) Error() string {
	return "dhtitem: node refused with code " + strconv.FormatInt(e.code, 10)
}

// DefaultBootstrap returns the names of public nodes that lead a client that
// knows no other into the DHT.
func DefaultBootstrap() []string {
	return []string{
		"router.bittorrent.com:6881",
		"dht.transmissionbt.com:6881",
		"router.utorrent.com:6881",
		"dht.libtorrent.org:25401",
	}
}

// Config is what New needs.
type Config struct {
	// Conn is the UDP socket. The client owns it and closes it.
	Conn net.PacketConn
	// Lookup resolves the names of Bootstrap. nil uses the system.
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	// Bootstrap are nodes, as host:port, that are asked while too few others
	// are known. nil selects DefaultBootstrap, an empty list none.
	Bootstrap []string
	// Nodes are those that Client.Nodes returned in an earlier run.
	Nodes []netip.AddrPort
}

// Client looks items up and stores them. Its methods are safe for concurrent
// use. Use one for the whole process: all its calls share a limit of 32
// queries at a time and, after a burst of 100, ten a second.
type Client struct {
	conn    net.PacketConn
	lookup  func(ctx context.Context, host string) ([]netip.Addr, error)
	closed  chan struct{}
	done    chan struct{}
	slots   chan struct{}              // the queries in flight
	pending map[string]*query          // by transaction, under mu
	known   map[netip.AddrPort]contact // under mu
	pace    pacer
	names   []string
	close   func() error
	mu      sync.Mutex
	id      ID
}

type query struct {
	reply chan dict // buffered: takes the one reply
	to    netip.AddrPort
}

// contact is a node of which an answer came, or which an earlier run knew.
type contact struct {
	seen time.Time
	id   ID
}

// New starts a client on c.Conn. It sends nothing and resolves no name before
// the first search.
func New(c Config) (*Client, error) {
	if c.Conn == nil {
		return nil, errNoConn
	}
	cl := &Client{
		conn: c.Conn, lookup: c.Lookup, names: c.Bootstrap,
		closed: make(chan struct{}), done: make(chan struct{}),
		slots:   make(chan struct{}, inFlight),
		pace:    pacer{silent: map[netip.AddrPort]time.Time{}, stored: map[ID]putRecord{}},
		pending: map[string]*query{}, known: map[netip.AddrPort]contact{},
	}
	if cl.lookup == nil {
		cl.lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
		}
	}
	if cl.names == nil {
		cl.names = DefaultBootstrap()
	}
	_, _ = rand.Read(cl.id[:]) // never fails
	for _, a := range c.Nodes {
		if a = unmap(a); usable(a) && len(cl.known) < maxNodes {
			cl.known[a] = contact{}
		}
	}
	cl.close = sync.OnceValue(func() error {
		close(cl.closed)
		err := cl.conn.Close()
		<-cl.done
		return err
	})
	go cl.read()
	return cl, nil
}

// Close ends all calls and closes the socket.
func (c *Client) Close() error { return c.close() }

// Nodes returns nodes that answered, the latest first. Keep them for the next
// run, which then does not depend on the bootstrap nodes.
func (c *Client) Nodes() []netip.AddrPort {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]netip.AddrPort, 0, len(c.known))
	for a := range c.known {
		out = append(out, a)
	}
	slices.SortFunc(out, func(a, b netip.AddrPort) int {
		return cmp.Or(c.known[b].seen.Compare(c.known[a].seen), a.Compare(b))
	})
	return out
}

func (c *Client) read() {
	defer close(c.done)
	buf := make([]byte, maxPacket)
	for {
		n, from, err := c.conn.ReadFrom(buf)
		if err != nil {
			// Some systems report an unreachable node here. Only Close ends
			// the reader.
			select {
			case <-c.closed:
				return
			case <-time.After(readPause):
			}
			continue
		}
		if a, ok := from.(*net.UDPAddr); ok {
			c.deliver(unmap(a.AddrPort()), slices.Clone(buf[:n]))
		}
	}
}

// deliver hands a reply to its query. Everything else is dropped, queries of
// other nodes included.
func (c *Client) deliver(from netip.AddrPort, packet []byte) {
	msg, err := parseDict(packet)
	if err != nil {
		return
	}
	t := string(msg.str("t"))
	c.mu.Lock()
	defer c.mu.Unlock()
	if q := c.pending[t]; q != nil && q.to == from {
		delete(c.pending, t)
		q.reply <- msg
	}
}

// ask sends a query and returns the "r" of the answer.
func (c *Client) ask(ctx context.Context, to netip.AddrPort, method string, args dict) (dict, error) {
	if err := c.admit(ctx); err != nil {
		return nil, err
	}
	defer func() { <-c.slots }()
	args["id"] = c.id[:]
	q := &query{reply: make(chan dict, 1), to: to}
	var tid [4]byte
	_, _ = rand.Read(tid[:]) // never fails
	t := string(tid[:])
	c.mu.Lock()
	c.pending[t] = q
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.pending[t] == q {
			delete(c.pending, t)
		}
	}()
	msg := appendDict(nil, dict{"a": args, "q": []byte(method), "ro": int64(1), "t": tid[:], "y": []byte("q")})
	if _, err := c.conn.WriteTo(msg, net.UDPAddrFromAddrPort(to)); err != nil {
		return nil, c.cause(err)
	}
	timer := time.NewTimer(queryTimeout)
	defer timer.Stop()
	select {
	case reply := <-q.reply:
		return c.answer(to, reply)
	case <-timer.C:
		return nil, errTimeout
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-c.closed:
		return nil, ErrClosed
	}
}

// answer reads a reply and remembers its node.
func (c *Client) answer(from netip.AddrPort, reply dict) (dict, error) {
	if string(reply.str("y")) == "e" {
		e := &queryError{}
		if list, _ := reply["e"].([]any); len(list) > 0 {
			e.code, _ = list[0].(int64)
		}
		return nil, e
	}
	r := reply.dict("r")
	id := r.str("id")
	if len(id) != len(ID{}) {
		return nil, errBencode
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.known[from] = contact{id: ID(id), seen: time.Now()}
	if len(c.known) > maxNodes {
		oldest := from
		for a, n := range c.known {
			if n.seen.Before(c.known[oldest].seen) {
				oldest = a
			}
		}
		delete(c.known, oldest)
	}
	return r, nil
}

// cause is ErrClosed for any failure of a closed client.
func (c *Client) cause(err error) error {
	select {
	case <-c.closed:
		return ErrClosed
	default:
		return err
	}
}

func unmap(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}

// usable reports whether a can be the address of a node. Nodes name others,
// and must not lead the client into its own network.
func usable(a netip.AddrPort) bool {
	ip := a.Addr()
	if a.Port() == 0 || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	b := ip.As4()
	return b[0] != 100 || b[1]&0xc0 != 64 // 100.64.0.0/10, shared by a provider or an overlay
}
