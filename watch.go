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
	watched  = 4         // nodes asked by a poll
	research = time.Hour // nodes come and go
)

// Watcher asks for one item repeatedly. A poll costs four small packets and
// their answers; once an hour, or when fewer than half of those nodes answer,
// it is a full search.
type Watcher struct {
	due    time.Time
	c      *Client
	key    ed25519.PublicKey
	salt   []byte
	nodes  []netip.AddrPort
	mu     sync.Mutex
	latest int64 // the number of the last item returned, -1 before
}

// Watch returns a Watcher of the item under key and salt. It does nothing
// between polls and need not be closed.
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
			if len(w.nodes) < watched {
				w.nodes = append(w.nodes, n.addr)
			}
		}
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

// ask asks the known nodes and reports whether enough of them answered.
func (w *Watcher) ask(ctx context.Context, s *search) bool {
	target := Target(w.key, w.salt)
	answers := make([]dict, len(w.nodes))
	var wg sync.WaitGroup
	for i, a := range w.nodes {
		wg.Go(func() {
			args := dict{"target": target[:]}
			if w.latest >= 0 {
				args["seq"] = w.latest
			}
			answers[i], _ = w.c.ask(ctx, a, "get", args)
		})
	}
	wg.Wait()
	n := 0
	for _, r := range answers {
		if r != nil {
			n++
			s.offer(r)
		}
	}
	return n > 0 && 2*n >= len(w.nodes)
}
