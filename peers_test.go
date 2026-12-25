package btdht

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestPeers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSwarm(300, 300)
		s.each(func(i int, n *fake) { n.dead, n.noItems = i%5 == 1, i%5 == 2 })
		d, hash := s.join(t), ID{1, 2, 3}
		for p, err := range d.Peers(t.Context(), hash) {
			t.Errorf("before: %v, %v", p, err)
		}
		if n, err := d.Announce(t.Context(), hash, 0); err != nil || n != (Stored{8, 8}) {
			t.Fatalf("%+v, %v", n, err)
		}
		if n, err := d.Announce(t.Context(), hash, 99); err != nil || n != (Stored{8, 8}) {
			t.Fatalf("%+v, %v", n, err)
		}
		s.each(func(_ int, n *fake) {
			if len(n.peers[hash]) > 0 {
				n.peers[hash] = append(n.peers[hash], netip.MustParseAddrPort("192.168.1.1:5"), netip.MustParseAddrPort("[fd00::1]:5"))
			}
		})
		var got []netip.AddrPort
		for p, err := range s.join(t).Peers(t.Context(), hash) {
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, p)
			time.Sleep(time.Minute) // a slow caller misses nothing
		}
		slices.SortFunc(got, netip.AddrPort.Compare)
		four, six := seenAt(0), seenAt(1)
		want := []netip.AddrPort{netip.AddrPortFrom(four.Addr(), 99), four, netip.AddrPortFrom(six.Addr(), 99), six}
		if !slices.Equal(got, want) {
			t.Errorf("%v", got)
		}

		// A loop that ends early ends the search.
		for _, err := range d.Peers(t.Context(), hash) {
			if err != nil {
				t.Error(err)
			}
			break
		}
		s.count()
		time.Sleep(time.Minute)
		if n := s.count(); n != 0 {
			t.Errorf("%d packets after the loop", n)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		var last error
		for _, err := range d.Peers(ctx, hash) {
			last = err
		}
		if !errors.Is(last, context.Canceled) {
			t.Errorf("cancelled: %v", last)
		}
	})
}

func TestClosest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSwarm(300, 300)
		s.each(func(i int, n *fake) { n.noItems = i%3 == 0 })
		id := ID{7}
		var want []Node
		for _, nodes := range s.nodes {
			for _, n := range closestOf(nodes, id, closestNodes) {
				want = append(want, Node{n.addr, n.id})
			}
		}
		slices.SortFunc(want, func(a, b Node) int { return id.compare(a.ID, b.ID) })
		if got, err := s.join(t).Closest(t.Context(), id); err != nil || !slices.Equal(got, want) {
			t.Errorf("%v, %v", got, err)
		}
	})
}

func TestPing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSwarm(2, 2)
		d := s.join(t)
		for _, nodes := range s.nodes {
			if id, err := d.Ping(t.Context(), nodes[1].addr); err != nil || id != nodes[1].id {
				t.Errorf("%v, %v", id, err)
			}
		}
		if n := s.count(); n != 2 {
			t.Errorf("%d packets", n)
		}
		if _, err := d.Ping(t.Context(), netip.MustParseAddrPort("192.168.1.1:5")); !errors.Is(err, ErrNoAnswer) {
			t.Error(err)
		}
		if _, err := d.Ping(t.Context(), netip.AddrPort{}); !errors.Is(err, ErrInvalid) {
			t.Error(err)
		}
	})
}
