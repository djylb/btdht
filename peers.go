package btdht

import (
	"cmp"
	"context"
	"errors"
	"iter"
	"net/netip"
	"slices"
)

// Peers searches both networks for peers of a torrent and returns them as
// they are found, each once. Its error comes last, if there is one. A torrent
// without peers gives nothing at all. The search waits while the caller does
// something else, and ends when the loop does.
func (d *DHT) Peers(ctx context.Context, infoHash ID) iter.Seq2[netip.AddrPort, error] {
	return func(yield func(netip.AddrPort, error) bool) {
		inner, cancel := context.WithCancel(ctx)
		found := make(chan netip.AddrPort)
		var failed error
		go func() {
			defer close(found)
			errs, err := d.each(inner, func(_ int, n *network) error {
				_, err := n.search(inner, goal{
					method: methodGetPeers, key: argHash, target: infoHash,
					got: func(r reply) { d.wire.peers(inner, r, found) },
				})
				return err
			})
			failed = cmp.Or(err, context.Cause(ctx), outcomeOf(errs))
		}()
		defer func() {
			cancel()
			for range found { // until the search has ended
			}
		}()
		seen := map[netip.AddrPort]bool{}
		for p := range found {
			if !seen[p] {
				seen[p] = true
				if !yield(p, nil) {
					return
				}
			}
		}
		if failed != nil {
			yield(netip.AddrPort{}, failed)
		}
	}
}

// peers passes on those of an answer that can be reached.
func (w *wire) peers(ctx context.Context, r reply, to chan<- netip.AddrPort) {
	for _, v := range r.body["values"].list {
		a, ok := parseEndpoint(v.str)
		if !ok || !w.families[w.familyOf(a.Addr())].usable(a) {
			continue
		}
		select {
		case to <- a:
		case <-ctx.Done():
			return
		}
	}
}

// Announce makes this machine known as a peer of a torrent, at the port or,
// with 0, at that of the DHT as others see it. Nodes forget it after about
// half an hour.
func (d *DHT) Announce(ctx context.Context, infoHash ID, port uint16) (Stored, error) {
	var nodes [families][]*candidate
	errs, err := d.each(ctx, func(i int, n *network) error {
		s, err := n.search(ctx, goal{method: methodGetPeers, key: argHash, target: infoHash, tokens: true})
		if err == nil {
			nodes[i] = s.closest()
		}
		return err
	})
	if err = cmp.Or(err, outcomeOf(errs)); err != nil {
		return Stored{}, err
	}
	taken, err := d.hand(ctx, nodes, func(n *network, c *candidate) error {
		args := dict{argHash: text(infoHash[:]), argToken: text(c.token), "port": number(int64(port))}
		if port == 0 {
			args["implied_port"] = number(1)
		}
		_, refused := n.ask(ctx, c.Addr, methodAnnounce, args)
		return refused
	})
	return storedOf(taken), err
}

// Closest returns the nodes closest to id, up to eight of each network.
func (d *DHT) Closest(ctx context.Context, id ID) ([]Node, error) {
	var found [families][]Node
	errs, err := d.each(ctx, func(i int, n *network) error {
		s, err := n.search(ctx, goal{method: methodFindNode, key: argTarget, target: id})
		if err == nil {
			found[i] = nodesOf(s.closest())
		}
		return err
	})
	if err = cmp.Or(err, outcomeOf(errs)); err != nil {
		return nil, err
	}
	out := slices.Concat(found[:]...)
	slices.SortFunc(out, func(a, b Node) int { return id.compare(a.ID, b.ID) })
	return out, nil
}

// Ping asks the node at an address for its ID. Unlike the nodes of a search
// it may be in a private network, since the caller names it.
func (d *DHT) Ping(ctx context.Context, addr netip.AddrPort) (ID, error) {
	addr = unmap(addr)
	if !addr.IsValid() || addr.Port() == 0 {
		return ID{}, ErrInvalid
	}
	if err := d.wire.start(ctx); err != nil {
		return ID{}, err
	}
	r, err := d.networks[d.wire.familyOf(addr.Addr())].ask(ctx, addr, methodPing, dict{})
	if errors.Is(err, errTimeout) {
		err = ErrNoAnswer
	}
	return r.id, err
}
