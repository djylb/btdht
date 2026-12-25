package btdht

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"net/netip"
	"sync"
	"time"
)

const (
	watched  = 2             // nodes of each network that a poll asks
	research = 3 * time.Hour // about half of all nodes are gone by then
)

// Watcher asks for one item again and again. A poll costs four small packets
// and their answers, two in each network. A node that does not answer is not
// asked again, another one takes its place. Every three hours, or when half of
// the eight nodes found are used up, a poll is a full search.
type Watcher struct {
	d      *DHT
	key    ed25519.PublicKey
	salt   []byte
	at     [families]post
	mu     sync.Mutex
	latest int64 // the number of the last item returned, -1 before
}

// post is what a Watcher knows in one network.
type post struct {
	due   time.Time
	nodes []netip.AddrPort // the closest first
	least int              // with fewer nodes left it searches again
}

// Watch returns a Watcher of the item under key and salt. It does nothing
// between polls and need not be closed. Poll no more often than once a minute,
// and less often while nothing is expected.
func (d *DHT) Watch(key ed25519.PublicKey, salt []byte) *Watcher {
	return &Watcher{d: d, key: bytes.Clone(key), salt: bytes.Clone(salt), latest: -1}
}

// Poll returns the item if it is newer than the one the last successful call
// returned, and ErrNotFound otherwise. Calls wait for each other.
func (w *Watcher) Poll(ctx context.Context) (Item, error) {
	if len(w.key) != ed25519.PublicKeySize || len(w.salt) > MaxSalt {
		return Item{}, ErrInvalid
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	best := &newest{key: w.key, salt: w.salt}
	errs, err := w.d.each(ctx, func(i int, n *network) error {
		p := &w.at[i]
		if time.Now().Before(p.due) && w.ask(ctx, n, p, best) {
			return nil
		}
		s, err := n.search(ctx, goal{
			target: Target(w.key, w.salt), method: methodGet, key: argTarget, items: true, tokens: true,
			got: func(r reply) { best.offer(r) },
		})
		if err != nil {
			return err
		}
		p.nodes = nil
		for _, c := range s.closest() {
			p.nodes = append(p.nodes, c.Addr)
		}
		p.least = (len(p.nodes) + 1) / 2
		p.due = time.Now().Add(research)
		return nil
	})
	if o := best.item; o != nil && o.Seq > w.latest {
		w.latest = o.Seq
		return *o, nil
	}
	return Item{}, cmp.Or(err, outcomeOf(errs), ErrNotFound)
}

// ask asks the closest nodes known, drops the silent ones and reports whether
// enough answered and enough are left.
func (w *Watcher) ask(ctx context.Context, n *network, p *post, best *newest) bool {
	target := Target(w.key, w.salt)
	nodes := p.nodes[:min(watched, len(p.nodes))]
	ok := make([]bool, len(nodes))
	var wg sync.WaitGroup
	for i, a := range nodes {
		wg.Go(func() {
			args := dict{argTarget: text(target[:])}
			if w.latest >= 0 {
				args[argSeq] = number(w.latest)
			}
			r, err := n.ask(ctx, a, methodGet, args)
			if ok[i] = err == nil; ok[i] {
				best.offer(r)
			}
		})
	}
	wg.Wait()
	var left []netip.AddrPort
	for i, a := range nodes {
		if ok[i] {
			left = append(left, a)
		}
	}
	answered := len(left)
	p.nodes = append(left, p.nodes[len(nodes):]...)
	return answered > 0 && len(p.nodes) >= p.least
}
