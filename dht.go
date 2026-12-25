package btdht

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
)

// DefaultBootstrap returns the names of public nodes that lead a client that
// knows no other into the DHT. Three of them have IPv6 addresses.
func DefaultBootstrap() []string {
	return []string{
		"dht.libtorrent.org:25401",
		"dht.transmissionbt.com:6881",
		"router.bittorrent.com:6881",
		"router.silotis.us:6881",
		"router.utorrent.com:6881",
	}
}

// Config is what New needs. The zero value is good for most programs.
type Config struct {
	// Conns are UDP sockets. With none, the DHT opens its own when it is
	// first used. One that is bound to all addresses of both families is
	// enough, and so is one for each family; what a socket cannot reach is
	// found out.
	//
	// The DHT owns them: Close closes them. To share a socket with another
	// protocol, give a PacketConn that reads only the packets for which
	// Match is true and whose Close leaves the socket open.
	Conns []net.PacketConn
	// State is what State returned in an earlier run. One that cannot be
	// used is ignored.
	State []byte
	// Bootstrap are nodes, as host:port, that are asked while too few others
	// are known. nil selects DefaultBootstrap, an empty list none.
	Bootstrap []string
	// Lookup resolves the names of Bootstrap to addresses of both families.
	// nil uses the system.
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
}

// DHT is a client of the DHT of BitTorrent, that of IPv4 and that of IPv6.
// Its methods are safe for concurrent use. Use one for the whole process: all
// its calls share the limits on what it sends.
type DHT struct {
	wire     *wire
	networks [families]*network
	close    func() error
}

// New makes a DHT. It opens no socket, sends nothing, resolves no name and
// starts no goroutine: the first call that needs the network does.
func New(c Config) *DHT {
	d := &DHT{wire: newWire(slices.Clone(c.Conns))}
	if c.Lookup == nil {
		c.Lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	if c.Bootstrap == nil {
		c.Bootstrap = DefaultBootstrap()
	}
	saved := parseState(c.State)
	for i := range d.networks {
		n := &network{
			wire: d.wire, family: &d.wire.families[i], index: i, id: randomID(),
			lookupIP: c.Lookup, bootstrap: slices.Clone(c.Bootstrap),
			known: map[netip.AddrPort]contact{}, silent: map[netip.AddrPort]quiet{}, places: map[ID]place{}, kept: map[ID]kept{},
		}
		for _, s := range saved[i] {
			if n.family.usable(s.Addr) {
				n.known[s.Addr] = contact{id: s.ID}
			}
		}
		d.networks[i] = n
	}
	d.close = sync.OnceValue(d.wire.close)
	return d
}

// Close ends all calls and closes the sockets.
func (d *DHT) Close() error { return d.close() }

// External returns the addresses that nodes saw this one at, for each family
// the one that most agree on first. Several with one node each mean a NAT
// that uses another port for every destination. It is empty before the first
// answers.
func (d *DHT) External() []External {
	return slices.Concat(d.wire.external(0), d.wire.external(1))
}

// Stats returns the counts so far.
func (d *DHT) Stats() Stats {
	d.wire.mu.Lock()
	s := d.wire.stats
	d.wire.mu.Unlock()
	for _, n := range d.networks {
		s.Known += len(n.remembered())
	}
	return s
}

// stateVersion begins a state. What follows are the nodes of IPv4, then those
// of IPv6, in the form that nodes send them, each list as a string.
const stateVersion = "btdht1"

// State returns the nodes known, for Config.State of the next run. That one
// then starts without the bootstrap nodes. It is a few kilobytes at most.
func (d *DHT) State() []byte {
	b := []byte(stateVersion)
	for _, n := range d.networks {
		var nodes []byte
		for _, c := range n.remembered() {
			nodes = appendEndpoint(append(nodes, c.ID[:]...), c.Addr)
		}
		b = appendString(b, nodes)
	}
	return b
}

func parseState(b []byte) [families][]Node {
	var out [families][]Node
	rest, ok := bytes.CutPrefix(b, []byte(stateVersion))
	if !ok {
		return out
	}
	p := parser{b: rest}
	for i, f := range newFamilies() {
		s, err := p.string()
		if err != nil {
			break
		}
		nodes := parseNodes(s, f.addrLen)
		out[i] = nodes[:min(len(nodes), maxKnown)]
	}
	return out
}

// errNoNetwork is a network that has no socket. It never leaves the package.
var errNoNetwork = errors.New("btdht: no socket for the network")

// each runs do for both networks at once. Its errors are those of do, or
// errNoNetwork.
func (d *DHT) each(ctx context.Context, do func(i int, n *network) error) ([families]error, error) {
	var errs [families]error
	if err := d.wire.start(ctx); err != nil {
		return errs, err
	}
	var wg sync.WaitGroup
	for i, n := range d.networks {
		if !d.wire.has(i) {
			errs[i] = errNoNetwork
			continue
		}
		wg.Go(func() { errs[i] = do(i, n) })
	}
	wg.Wait()
	return errs, nil
}

// outcomeOf is the error of a call to both networks: nil if one of them
// answered, and otherwise what says most.
func outcomeOf(errs [families]error) error {
	worst := ErrNoAnswer
	for _, err := range errs {
		switch {
		case err == nil:
			return nil
		case !errors.Is(err, ErrNoAnswer) && !errors.Is(err, errNoNetwork):
			worst = err
		}
	}
	return worst
}
