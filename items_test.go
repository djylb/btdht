package btdht

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestPutAndGet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSwarm(300, 300)
		s.each(func(i int, n *fake) { n.dead, n.noItems = i%5 == 1, i%5 == 2 })
		owner, k := s.join(t), testKey(1)
		both, four, six := s.join(t), s.join(t, only4), s.join(t, only6)
		if _, err := both.Get(t.Context(), public(k), []byte("s")); !errors.Is(err, ErrNotFound) {
			t.Fatalf("before: %v", err)
		}
		it := signed(t, k, 5, "first")
		if n, err := owner.Put(t.Context(), it); err != nil || n != (Stored{8, 8}) {
			t.Fatalf("stored at %+v, %v", n, err)
		}
		for name, d := range map[string]*DHT{"both": both, "IPv4": four, "IPv6": six, "two sockets": s.join(t, only4, only6)} {
			got, err := d.Get(t.Context(), public(k), []byte("s"))
			if d.Stats().Known == 0 {
				t.Errorf("%s: it learned nothing", name)
			}
			if v, _ := ParseBytes(got.Value); err != nil || got.Seq != 5 || string(v) != "first" || got.Verify() != nil {
				t.Errorf("%s: %+v, %v", name, got, err)
			}
		}
		if n, err := s.join(t, only6).Put(t.Context(), it); err != nil || n != (Stored{0, 8}) {
			t.Errorf("only IPv6: %+v, %v", n, err)
		}
		if _, err := both.Get(t.Context(), public(k), nil); !errors.Is(err, ErrNotFound) {
			t.Errorf("another salt: %v", err)
		}

		// It lasts as long as it is put again.
		time.Sleep(expiry - time.Minute)
		if _, err := owner.Put(t.Context(), it); err != nil {
			t.Errorf("again: %v", err)
		}
		time.Sleep(expiry - time.Minute)
		if _, err := both.Get(t.Context(), public(k), []byte("s")); err != nil {
			t.Errorf("after the renewal: %v", err)
		}
		time.Sleep(2 * time.Minute)
		if _, err := both.Get(t.Context(), public(k), []byte("s")); !errors.Is(err, ErrNotFound) {
			t.Errorf("after the end: %v", err)
		}
	})
}

func TestValue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSwarm(100, 100)
		value := []byte("d2:ih20:xxxxxxxxxxxxxxxxxxxxe")
		id, n, err := s.join(t).PutValue(t.Context(), value)
		if err != nil || n != (Stored{8, 8}) {
			t.Fatalf("%+v, %v", n, err)
		}
		for _, f := range closestOf(s.nodes[0], id, 3) {
			f.liar = true
		}
		if v, err := s.join(t).GetValue(t.Context(), id); err != nil || string(v) != string(value) {
			t.Errorf("%q, %v", v, err)
		}
		if _, err := s.join(t).GetValue(t.Context(), ID{1}); !errors.Is(err, ErrNotFound) {
			t.Error(err)
		}
		if _, _, err := s.join(t).PutValue(t.Context(), []byte("x")); !errors.Is(err, ErrInvalid) {
			t.Error(err)
		}
	})
}

// A newer item in one network keeps an older one out of both.
func TestStale(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSwarm(200, 200)
		k := testKey(2)
		if _, err := s.join(t, only6).Put(t.Context(), signed(t, k, 5, "five")); err != nil {
			t.Fatal(err)
		}
		d := s.join(t)
		var stale *StaleError
		for _, it := range []Item{signed(t, k, 4, "older"), signed(t, k, 5, "other")} {
			if n, err := d.Put(t.Context(), it); !errors.As(err, &stale) || stale.Seq != 5 || n != (Stored{}) {
				t.Errorf("%d: %+v, %v", it.Seq, n, err)
			}
		}
		if n, err := d.Replace(t.Context(), signed(t, k, 9, "nine"), 4); !errors.As(err, &stale) || stale.Seq != 5 {
			t.Errorf("made from an older one: %+v, %v", n, err)
		}
		if _, err := s.join(t, only4).Get(t.Context(), public(k), []byte("s")); !errors.Is(err, ErrNotFound) {
			t.Errorf("stored although it is stale: %v", err)
		}
		if n, err := d.Replace(t.Context(), signed(t, k, 9, "nine"), 5); err != nil || n != (Stored{8, 8}) {
			t.Errorf("made from the last one: %+v, %v", n, err)
		}
		if _, err := d.Replace(t.Context(), signed(t, k, 9, "nine"), 9); !errors.Is(err, ErrInvalid) {
			t.Error(err)
		}
	})
}

// Of two that write at the same time at most one succeeds everywhere, and the
// other one learns of it or leaves the newer item alone.
func TestTwoWriters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSwarm(100, 100)
		k := testKey(3)
		var wg sync.WaitGroup
		for i := range int64(2) {
			d := s.join(t)
			wg.Go(func() {
				time.Sleep(time.Duration(i) * 10 * time.Millisecond)
				_, _ = d.Put(t.Context(), signed(t, k, 10-i, strconv.Itoa(int(i))))
			})
		}
		wg.Wait()
		if it, err := s.join(t).Get(t.Context(), public(k), []byte("s")); err != nil || it.Seq != 10 {
			t.Errorf("%+v, %v", it, err)
		}
	})
}

func TestNewestGenuineItem(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSwarm(200, 200)
		k := testKey(4)
		target := Target(public(k), []byte("s"))
		// The newest are in the other network, the very newest is no item.
		for i, n := range closestOf(s.nodes[0], target, 8) {
			n.put(signed(t, k, int64(i), strconv.Itoa(i)))
		}
		for i, n := range closestOf(s.nodes[1], target, 8) {
			n.put(signed(t, k, int64(10+i), strconv.Itoa(10+i)))
			n.liar = i == 7
		}
		if it, err := s.join(t).Get(t.Context(), public(k), []byte("s")); err != nil || it.Seq != 16 {
			t.Errorf("%+v, %v", it, err)
		}
	})
}

func TestOneNetworkBroken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSwarm(200, 200)
		d, it := s.join(t), signed(t, testKey(5), 1, "x")
		s.cut[1] = true
		if n, err := d.Put(t.Context(), it); err != nil || n != (Stored{8, 0}) {
			t.Fatalf("%+v, %v", n, err)
		}
		if _, err := d.Get(t.Context(), it.Key, it.Salt); err != nil {
			t.Error(err)
		}
		// When it is back, only that one is asked.
		s.mu.Lock()
		s.cut[1] = false
		s.mu.Unlock()
		time.Sleep(time.Minute)
		s.count()
		if n, err := d.Put(t.Context(), it); err != nil || n != (Stored{8, 8}) {
			t.Errorf("%+v, %v", n, err)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		for a := range s.to {
			if a.Addr().Is4() {
				t.Fatal("the network that has the item was asked again")
			}
		}
	})
}

func TestNoWayOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSwarm(20, 20)
		s.each(func(_ int, n *fake) { n.dead = true })
		d, k := s.join(t), testKey(5)
		if _, err := d.Get(t.Context(), public(k), nil); !errors.Is(err, ErrNoAnswer) {
			t.Errorf("silent network: %v", err)
		}
		// Again and again: it goes easy, and tries once a minute.
		s.count()
		for range 600 {
			_, _ = d.Get(t.Context(), public(k), nil)
			time.Sleep(time.Second)
		}
		if n := s.count(); n < 2*5 || n > 2*15 {
			t.Errorf("%d packets in ten minutes", n)
		}
		time.Sleep(2 * time.Minute)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := d.Get(ctx, public(k), nil); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("deadline: %v", err)
		}
		time.Sleep(2 * time.Minute)
		done := make(chan error)
		go func() { _, err := d.Put(t.Context(), signed(t, k, 1, "x")); done <- err }()
		synctest.Wait()
		_ = d.Close()
		if err := <-done; !errors.Is(err, ErrClosed) {
			t.Errorf("closed: %v", err)
		}
	})
}

// Bootstrap nodes that answer but name no others are no way in.
func TestUselessBootstrap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSwarm(20, 20)
		s.each(func(_ int, n *fake) { n.table = nil })
		d := s.join(t)
		for range 100 {
			if _, err := d.Get(t.Context(), public(testKey(5)), nil); !errors.Is(err, ErrNoAnswer) {
				t.Fatal(err)
			}
		}
		if n := s.count(); n != 2 {
			t.Errorf("%d packets", n)
		}
	})
}

// The nodes of an earlier run replace the bootstrap nodes, and dead ones do
// not keep it from starting.
func TestState(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSwarm(300, 300)
		first, k := s.join(t), testKey(6)
		if _, err := first.Put(t.Context(), signed(t, k, 1, "x")); err != nil {
			t.Fatal(err)
		}
		state := first.State()
		if len(state) > 13000 {
			t.Errorf("%d bytes", len(state))
		}
		d := New(Config{Conns: []net.PacketConn{s.pipe(dual)}, State: state, Bootstrap: []string{}})
		if _, err := d.Get(t.Context(), public(k), []byte("s")); err != nil {
			t.Error(err)
		}
		_ = d.Close()

		s.each(func(_ int, n *fake) {
			if n.addr != s.nodes[0][0].addr {
				n.dead = true
			}
		})
		for _, n := range s.nodes[0][0].table {
			n.dead = false
		}
		d = New(Config{Conns: []net.PacketConn{s.pipe(only4)}, State: state, Lookup: s.lookup, Bootstrap: []string{"a.example:6881"}})
		start := time.Now()
		if _, err := d.Get(t.Context(), public(testKey(9)), nil); !errors.Is(err, ErrNotFound) || time.Since(start) > 2*time.Minute {
			t.Errorf("%v after %v", err, time.Since(start))
		}
		_ = d.Close()
		for _, bad := range []string{"", "x", stateVersion, stateVersion + "9:x", stateVersion + "3:abc0:"} {
			if n := New(Config{State: []byte(bad)}).Stats().Known; n != 0 {
				t.Errorf("%q: %d nodes", bad, n)
			}
		}
	})
}

// A node that names ever closer nodes does not keep a search going for ever.
func TestEndlessNodes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSwarm(1000, 0)
		k := testKey(6)
		all := closestOf(s.nodes[0], Target(public(k), nil), 1000)
		for i, n := range all { // each knows only those a little closer
			n.table, n.dead = all[max(0, i-8):max(1, i)], false
			n.noItems = i < 900
		}
		_, err := s.join(t, only4).Get(t.Context(), public(k), nil)
		if n := s.count(); err != nil && !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrNoAnswer) || n > maxQueries {
			t.Errorf("%d packets, %v", n, err)
		}
	})
}

func TestWatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSwarm(300, 300)
		owner, k := s.join(t), testKey(3)
		w := s.join(t).Watch(public(k), []byte("s"))
		if _, err := w.Poll(t.Context()); !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
		for seq := range int64(3) {
			if _, err := owner.Put(t.Context(), signed(t, k, seq, "x")); err != nil {
				t.Fatal(err)
			}
			s.count()
			if it, err := w.Poll(t.Context()); err != nil || it.Seq != seq {
				t.Fatalf("%d: %+v, %v", seq, it, err)
			}
			if _, err := w.Poll(t.Context()); !errors.Is(err, ErrNotFound) {
				t.Fatalf("the same again: %v", err)
			}
			if n := s.count(); n != 2*2*watched {
				t.Errorf("two polls took %d packets", n)
			}
		}
		// The nodes it asks go away: it finds others.
		s.mu.Lock()
		for _, nodes := range s.nodes {
			for _, n := range closestOf(nodes, Target(public(k), []byte("s")), 4) {
				n.dead = true
			}
		}
		s.mu.Unlock()
		if _, err := owner.Put(t.Context(), signed(t, k, 9, "x")); err != nil {
			t.Fatal(err)
		}
		if it, err := w.Poll(t.Context()); err != nil || it.Seq != 9 {
			t.Errorf("after a loss: %+v, %v", it, err)
		}
	})
}

// What the calls of a program that keeps an item cost, for the documentation.
func TestCost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSwarm(600, 600)
		s.each(func(i int, n *fake) { n.dead, n.noItems = i%5 == 1, i%5 == 2 })
		var first, again, get int
		const items = 10
		d := s.join(t)
		for i := range byte(items) {
			it := signed(t, testKey(20+i), 1, "x")
			s.count()
			if n, err := d.Put(t.Context(), it); err != nil || n != (Stored{8, 8}) {
				t.Fatalf("%+v, %v", n, err)
			}
			n := s.count()
			if first += n; i == 0 {
				t.Logf("queries: the very first put %d", n)
			}
			if n, err := d.Put(t.Context(), it); err != nil || n != (Stored{8, 8}) || s.count() != 0 {
				t.Errorf("sent again at once: %+v, %v", n, err)
			}
			if _, err := s.join(t).Get(t.Context(), it.Key, it.Salt); err != nil {
				t.Error(err)
			}
			get += s.count()
			time.Sleep(time.Minute)
		}
		time.Sleep(Renewal())
		for i := range byte(items) {
			if _, err := d.Put(t.Context(), signed(t, testKey(20+i), 1, "x")); err != nil {
				t.Error(err)
			}
		}
		again = s.count()
		t.Logf("queries: first put %d, renewal %d, get of a new client %d", first/items, again/items, get/items)
		if again > 60*items {
			t.Error("a renewal costs too much")
		}
	})
}
