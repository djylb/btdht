package dhtitem

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"time"
)

// The limits that keep a client from being a burden to the network. They hold
// for all calls of a Client together.
const (
	inFlight  = 32                     // queries that wait for an answer
	perQuery  = 100 * time.Millisecond // ten queries a second in the long run
	burst     = 100                    // queries that need not wait, enough for a search
	silence   = time.Hour              // for a node that did not answer while others did
	renewal   = time.Hour              // BEP 44: items are announced again once an hour
	spread    = 15 * time.Minute
	pauseLow  = 5 * time.Second // after a search that nobody answered, doubling
	pauseHigh = time.Minute
)

// Renewal returns how long to wait before an unchanged item is put again: an
// hour and a random part of a quarter, so that many programs started together
// do not send together. Nodes keep an item for two hours.
func Renewal() time.Duration {
	return renewal + rand.N(spread) //nolint:gosec // spreads load, hides nothing
}

// pacer holds the limits. Its fields are under Client.mu.
type pacer struct {
	silent map[netip.AddrPort]time.Time // until when a node is left alone
	stored map[ID]putRecord             // complete puts of the last hour
	budget time.Time                    // when all queries so far are paid for
	resume time.Time                    // no search before, after one without an answer
	pause  time.Duration
}

type putRecord struct {
	at  time.Time
	sig string
}

// admit waits until one more query may be sent, and takes a place among those
// in flight. The caller frees it.
func (c *Client) admit(ctx context.Context) error {
	select {
	case c.slots <- struct{}{}:
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-c.closed:
		return ErrClosed
	}
	c.mu.Lock()
	now := time.Now()
	if c.pace.budget.Before(now) {
		c.pace.budget = now
	}
	wait := c.pace.budget.Sub(now) - burst*perQuery
	c.pace.budget = c.pace.budget.Add(perQuery)
	c.mu.Unlock()
	if wait < 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	var err error
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		err = context.Cause(ctx)
	case <-c.closed:
		err = ErrClosed
	}
	c.mu.Lock()
	c.pace.budget = c.pace.budget.Add(-perQuery) // nothing was sent
	c.mu.Unlock()
	<-c.slots
	return err
}

// resting reports whether a search has to wait, since the last ones found no
// network.
func (c *Client) resting() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Before(c.pace.resume)
}

// unheard notes a search that no node answered.
func (c *Client) unheard() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pace.pause = min(max(2*c.pace.pause, pauseLow), pauseHigh)
	c.pace.resume = time.Now().Add(c.pace.pause)
}

// heard notes a search that some nodes answered: those that did not are left
// alone for a while.
func (c *Client) heard(list []*candidate) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pace.pause = 0
	now := time.Now()
	for a, until := range c.pace.silent {
		if !now.Before(until) {
			delete(c.pace.silent, a)
		}
	}
	for _, n := range list {
		if n.state == gone {
			delete(c.known, n.addr)
		}
		if n.silent {
			c.pace.silent[n.addr] = now.Add(silence)
		}
	}
}

// fresh reports whether all copies of it were stored less than an hour ago.
func (c *Client) fresh(it Item) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, ok := c.pace.stored[Target(it.Key, it.Salt)]
	return ok && r.sig == string(it.Sig) && time.Since(r.at) < renewal
}

func (c *Client) noteStored(it Item) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, r := range c.pace.stored {
		if time.Since(r.at) >= renewal {
			delete(c.pace.stored, id)
		}
	}
	c.pace.stored[Target(it.Key, it.Salt)] = putRecord{at: time.Now(), sig: string(it.Sig)}
}
