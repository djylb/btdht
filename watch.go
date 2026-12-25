package dhtitem

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net/netip"
	"sync"
	"time"
)

const (
	watched  = 4             // nodes asked by a poll
	research = 3 * time.Hour // about half of all nodes are gone by then
)

// Watcher asks for one item repeatedly. A poll costs four small packets and
// their answers. A node that does not answer is not asked again, another one
// takes its place. Every three hours, or when half of the eight nodes found
// are used up, a poll is a full search.
type Watcher struct {
	due    time.Time
	c      *Client
	key    ed25519.PublicKey
	salt   []byte
	nodes  []netip.AddrPort // the closest first
	mu     sync.Mutex
	least  int   // with fewer nodes left it searches again
	latest int64 // the number of the last item returned, -1 before
}

// Watch returns a Watcher of the item under key and salt. It does nothing
// between polls and need not be closed. Poll no more often than once a minute,
// and less often while nothing is expected.
func (c *Client) Watch(key ed25519.PublicKey, salt []byte) *Watcher {
	return &Watcher{c: c, key: bytes.Clone(key), salt: bytes.Clone(salt), latest: -1}
}

// Poll returns the item if it is newer than the one the last successful call
// returned, and ErrNotFound otherwise. Calls wait for each other.
func (w *Watcher) Poll(ctx context.Context) (Item, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	s := &search{c: w.c, key: w.key, salt: w.salt}
	if !time.Now().Before(w.due) || !w.ask(ctx, s) {
		var err error
		// The whole search: only then are the closest nodes known.
		if s, err = w.c.search(ctx, w.key, w.salt, 0); err != nil {
			return Item{}, err
		}
		w.nodes = w.nodes[:0]
		for _, n := range s.closest() {
			w.nodes = append(w.nodes, n.addr)
		}
		w.least = (len(w.nodes) + 1) / 2
		w.due = time.Now().Add(research)
	}
	if s.item != nil && s.item.Seq <= w.latest {
		s.item = nil
	}
	it, err := s.result()
	if err == nil {
		w.latest = it.Seq
	}
	return it, err
}

// ask asks the closest known nodes, drops the silent ones and reports whether
// enough answered and enough are left.
func (w *Watcher) ask(ctx context.Context, s *search) bool {
	target := Target(w.key, w.salt)
	nodes := w.nodes[:min(watched, len(w.nodes))]
	answers := make([]dict, len(nodes))
	var wg sync.WaitGroup
	for i, a := range nodes {
		wg.Go(func() {
			args := dict{argTarget: target[:]}
			if w.latest >= 0 {
				args["seq"] = w.latest
			}
			answers[i], _ = w.c.ask(ctx, a, "get", args)
		})
	}
	wg.Wait()
	var left []netip.AddrPort
	for i, r := range answers {
		if r != nil {
			left = append(left, nodes[i])
			s.offer(r)
		}
	}
	enough := len(left) > 0 && 2*len(left) >= len(nodes)
	w.nodes = append(left, w.nodes[len(nodes):]...)
	return enough && len(w.nodes) >= w.least
}
