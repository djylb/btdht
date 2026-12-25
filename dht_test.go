package btdht

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// A DHT that nobody uses leaves no trace: no packet, no name resolved, no
// socket and no goroutine.
func TestQuietUntilUsed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSwarm(20, 20)
		lookups := 0
		before := runtime.NumGoroutine()
		for _, conns := range [][]net.PacketConn{nil, {s.pipe(dual)}} {
			d := New(Config{Conns: conns, Lookup: func(context.Context, string) ([]netip.Addr, error) { lookups++; return nil, nil }})
			_, _, _ = d.Watch(public(testKey(1)), nil), d.State(), d.External()
			time.Sleep(24 * time.Hour)
			if n := runtime.NumGoroutine(); n != before || d.Stats() != (Stats{}) || d.wire.sockets != nil || lookups != 0 || s.count() != 0 {
				t.Errorf("%d goroutines more, %+v, %d lookups", n-before, d.Stats(), lookups)
			}
			if err := d.Close(); err != nil {
				t.Error(err)
			}
			if _, err := d.Get(t.Context(), public(testKey(1)), nil); !errors.Is(err, ErrClosed) {
				t.Errorf("closed: %v", err)
			}
			_ = d.Close()
		}
	})
}

// Without sockets given it opens one for each family that the system has.
func TestOwnSockets(t *testing.T) {
	d := New(Config{Bootstrap: []string{}})
	if _, err := d.Get(t.Context(), public(testKey(1)), nil); !errors.Is(err, ErrNoAnswer) {
		t.Error(err)
	}
	if len(d.wire.sockets) == 0 {
		t.Error("no socket")
	}
	if err := d.Close(); err != nil {
		t.Error(err)
	}
}

// Packets that answer nothing change nothing but a count.
func TestForeignPackets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSwarm(30, 0)
		p := s.pipe(only4)
		d := New(Config{Conns: []net.PacketConn{p}, Lookup: s.lookup, Bootstrap: []string{"a.example:6881"}})
		defer func() { _ = d.Close() }()
		junk := []string{"", "i5e", "d", "de", "d1:t4:", strings.Repeat("l", 3000), "d1:rd2:id20:xxxxxxxxxxxxxxxxxxxxe1:t4:abcd1:y1:re", "\x40QUIC"}
		for _, b := range junk {
			p.in <- packet{[]byte(b), s.nodes[0][1].addr}
		}
		if n, err := d.Put(t.Context(), signed(t, testKey(7), 1, "x")); err != nil || n != (Stored{IPv4: 8}) {
			t.Errorf("%+v, %v", n, err)
		}
		if st := d.Stats(); st.Dropped < uint64(len(junk)) || st.Answered == 0 || st.Known == 0 {
			t.Errorf("%+v", st)
		}
	})
}

func TestExternal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSwarm(100, 100)
		for _, n := range s.nodes[1] {
			n.port = 1000 + int(n.addr.Addr().As16()[7]) // another one for each destination
		}
		d := s.join(t)
		_, _ = d.Get(t.Context(), public(testKey(1)), nil)
		all := d.External()
		if all[0].Addr != seenAt(0) || all[0].Nodes < 8 || all[0].Nodes > votes || all[1].Nodes != 1 || len(all) < 9 {
			t.Errorf("%v", all)
		}
		for i, n := range d.networks {
			if !n.self().fits(seenAt(i).Addr()) {
				t.Errorf("the ID does not fit %v", seenAt(i))
			}
		}
		// A minority that says something else does not make it change its ID.
		id := d.networks[0].self()
		for i := range byte(all[0].Nodes / 2) {
			d.wire.outside[0].vote(netip.PrefixFrom(netip.AddrFrom4([4]byte{99, 1, 1, i}), 32), netip.MustParseAddrPort("99.9.9.9:9"))
		}
		if d.networks[0].self() != id {
			t.Error("the ID changed")
		}
	})
}
