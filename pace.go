package btdht

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"time"
)

// The limits that keep this client from being a burden to the network, for
// all its calls and both families together. Nodes in use bear far more: they
// answer about a hundred queries a second of all askers together, and stop
// listening to one that sends fifty packets in ten seconds.
const (
	inFlight = 32                     // queries that wait for an answer
	perQuery = 100 * time.Millisecond // ten queries a second in the long run
	burst    = 100                    // queries that need not wait, enough for a search

	siteQueries = 10 // to one node in each window
	siteWindow  = 10 * time.Second
	siteEntries = 1024 // windows kept before the old ones are cleared

	renewal = time.Hour // BEP 44: items are announced again once an hour
	spread  = 15 * time.Minute
)

// Renewal returns how long to wait before an unchanged item is put again: an
// hour and a random part of a quarter, so that many programs started together
// do not send together. Nodes keep an item for two hours.
func Renewal() time.Duration {
	return renewal + rand.N(spread) //nolint:gosec // spreads load, hides nothing
}

// pace holds the limits. Its fields are under wire.mu.
type pace struct {
	sites  map[netip.Prefix]window
	budget time.Time // when all queries so far are paid for
}

// window counts the queries to one node.
type window struct {
	since time.Time
	n     int
}

// admit waits until one more query may go to the node, and takes a place
// among those in flight. The caller frees it.
func (w *wire) admit(ctx context.Context, site netip.Prefix) error {
	for {
		wait := w.siteTurn(site)
		if wait <= 0 {
			break
		}
		if err := w.sleep(ctx, wait); err != nil {
			return err
		}
	}
	select {
	case w.slots <- struct{}{}:
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-w.closed:
		return ErrClosed
	}
	if wait := w.spend(perQuery) - burst*perQuery; wait > 0 {
		if err := w.sleep(ctx, wait); err != nil {
			w.spend(-perQuery) // nothing was sent
			<-w.slots
			return err
		}
	}
	return nil
}

// spend charges the budget and returns how far it was ahead of the time.
func (w *wire) spend(d time.Duration) time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now()
	if w.pace.budget.Before(now) {
		w.pace.budget = now
	}
	ahead := w.pace.budget.Sub(now)
	w.pace.budget = w.pace.budget.Add(d)
	return ahead
}

// siteTurn counts a query to a node, or returns how long to wait first.
func (w *wire) siteTurn(site netip.Prefix) time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now()
	s, ok := w.pace.sites[site]
	if !ok && len(w.pace.sites) >= siteEntries {
		for k, o := range w.pace.sites {
			if now.Sub(o.since) >= siteWindow {
				delete(w.pace.sites, k)
			}
		}
	}
	if now.Sub(s.since) >= siteWindow {
		s = window{since: now}
	}
	if s.n == siteQueries {
		return s.since.Add(siteWindow).Sub(now)
	}
	s.n++
	w.pace.sites[site] = s
	return 0
}

func (w *wire) sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-w.closed:
		return ErrClosed
	}
}
