package btdht

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestUsable(t *testing.T) {
	f := newFamilies()
	for s, want := range map[string]bool{
		"100.1.0.1:1": true, "8.8.8.8:53": true, "8.8.8.8:0": false, "10.1.1.1:1": false, "100.64.0.1:1": false, "127.0.0.1:1": false,
		"192.0.2.1:1": false, "224.0.0.1:1": false, "255.255.255.255:1": false, "0.0.0.0:1": false,
		"[2600::1]:1": true, "[2001:4860::1]:1": true, "[2001::1]:1": false, "[2001:db8::1]:1": false, "[2002::1]:1": false, "[3fff::1]:1": false,
		"[fd00::1]:1": false, "[fe80::1]:1": false, "[fe80::1%a]:1": false, "[::1]:1": false, "[ff02::1]:1": false, "[::ffff:8.8.8.8]:1": false, "[64:ff9b::1]:1": false,
	} {
		a := netip.MustParseAddrPort(s)
		if got := f[0].usable(a) || f[1].usable(a); got != want {
			t.Errorf("%s: %v", s, got)
		}
	}
}

// spaced fails if more than count of the times lie within any stretch of the
// length.
func spaced(t *testing.T, times []time.Duration, count int, length time.Duration) {
	t.Helper()
	slices.Sort(times)
	for i := count; i < len(times); i++ {
		if times[i]-times[i-count] < length {
			t.Fatalf("more than %d queries in %v", count, length)
		}
	}
}

func TestLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newWire(nil)
		start := time.Now()
		all := make([]time.Duration, 0, 300)
		times := map[netip.Prefix][]time.Duration{}
		for i := range 300 {
			site := netip.PrefixFrom(netip.AddrFrom4([4]byte{1, 1, 1, byte(i % 7)}), 32)
			if err := w.admit(t.Context(), site); err != nil {
				t.Fatal(err)
			}
			<-w.slots
			all = append(all, time.Since(start))
			times[site] = append(times[site], time.Since(start))
		}
		spaced(t, all, burst+1+int(siteWindow/perQuery), siteWindow)
		// Far below the fifty in ten seconds that others tolerate.
		for _, l := range times {
			spaced(t, l, 2*siteQueries, siteWindow)
		}
		// Calls that end while they wait do not delay the ones after.
		for i := range byte(200) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
			if w.admit(ctx, netip.PrefixFrom(netip.AddrFrom4([4]byte{2, 2, 2, i}), 32)) == nil {
				<-w.slots
			}
			cancel()
		}
		if ahead := w.spend(0); ahead > (burst+20)*perQuery {
			t.Errorf("%v ahead", ahead)
		}
	})
}

// No more than so many queries wait for an answer at a time.
func TestInFlight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newWire(nil)
		for i := range byte(2 * inFlight) {
			go func() {
				if w.admit(t.Context(), netip.PrefixFrom(netip.AddrFrom4([4]byte{1, 1, 1, i}), 32)) == nil {
					w.count(&w.stats.Sent)
				}
			}()
		}
		synctest.Wait()
		if n := w.stats.Sent; n != inFlight {
			t.Errorf("%d queries", n)
		}
		close(w.closed)
	})
}
