package btdht

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"errors"
	"maps"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// settle is how long Get waits for a newer item after the first one.
const settle = time.Second

// ErrNotFound means that nodes answered and none has what was asked for.
var ErrNotFound = errors.New("btdht: not found")

// StaleError reports that the network has an item that the one to put must
// not replace. Seq is the highest number seen: sign again with a higher one.
type StaleError struct{ Seq int64 }

func (e *StaleError) Error() string {
	return "btdht: the network has an item with sequence number " + strconv.FormatInt(e.Seq, 10)
}

// Stored is how many nodes of each network took something, eight at most.
// One is enough for others to find it, more last longer. Zero means that the
// network is not there or that its nodes refused.
type Stored struct{ IPv4, IPv6 int }

func storedOf(n [families]int) Stored { return Stored{IPv4: n[0], IPv6: n[1]} }

// Get returns the newest item under key and salt. It searches both networks
// at once. After the first item it waits for the queries still under way,
// but no more than a second: a newer item that only slower nodes have, of the
// other network for example, can be missed.
func (d *DHT) Get(ctx context.Context, key ed25519.PublicKey, salt []byte) (Item, error) {
	if len(key) != ed25519.PublicKeySize || len(salt) > MaxSalt {
		return Item{}, ErrInvalid
	}
	best := newest{key: bytes.Clone(key), salt: bytes.Clone(salt)}
	err := d.first(ctx, goal{target: Target(key, salt)}, settle, best.offer)
	if best.item != nil {
		return *best.item, nil
	}
	return Item{}, err
}

// GetValue returns the value, bencoded, whose place is target.
func (d *DHT) GetValue(ctx context.Context, target ID) ([]byte, error) {
	var mu sync.Mutex
	var found []byte
	err := d.first(ctx, goal{target: target}, 0, func(r reply) bool {
		v := r.body["v"].raw
		if v == nil || ValueTarget(v) != target {
			return false
		}
		mu.Lock()
		defer mu.Unlock()
		found = bytes.Clone(v)
		return true
	})
	if found != nil {
		return found, nil
	}
	return nil, err
}

// first searches both networks for an item. When offer has accepted an
// answer, the search goes on for no more than wait. The error is for a search
// without one.
func (d *DHT) first(ctx context.Context, g goal, wait time.Duration, offer func(reply) bool) error {
	inner, cancel := context.WithCancel(ctx)
	defer cancel()
	var timer *time.Timer
	var once sync.Once
	g.method, g.key, g.items, g.tokens = methodGet, argTarget, true, true
	g.got = func(r reply) {
		if offer(r) {
			once.Do(func() { timer = time.AfterFunc(wait, cancel) })
		}
	}
	errs, err := d.each(inner, func(_ int, n *network) error {
		_, err := n.search(inner, g)
		return err
	})
	if timer != nil {
		timer.Stop()
	}
	return cmp.Or(err, context.Cause(ctx), outcomeOf(errs), ErrNotFound)
}

// newest keeps the genuine item with the highest number of those offered.
type newest struct {
	item *Item
	key  ed25519.PublicKey
	salt []byte
	mu   sync.Mutex
}

// offer reports whether the answer has a genuine item, newer or not.
func (w *newest) offer(r reply) bool {
	seq, v := r.body[argSeq], r.body["v"].raw
	if seq.kind != 'i' || v == nil {
		return false
	}
	w.mu.Lock()
	seen := w.item
	w.mu.Unlock()
	if seen != nil && seq.num <= seen.Seq {
		return true
	}
	it := Item{Key: w.key, Salt: w.salt, Value: bytes.Clone(v), Sig: bytes.Clone(r.body["sig"].str), Seq: seq.num}
	if it.Verify() != nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.item == nil || it.Seq > w.item.Seq {
		w.item = &it
	}
	return true
}

// Put stores the item at the nodes closest to its place, in both networks,
// since whoever looks for it may have only one. If any node of either has a
// newer item, or another one with the same number, the error is a *StaleError
// and nothing is stored in either. Only if another program puts one at the
// same moment can a few nodes have taken this one.
//
// An item that is already there, unchanged, stays for another two hours.
// Renewal says when to repeat the call. A network whose eight nodes all took
// it less than an hour ago is not asked again and counts as before.
func (d *DHT) Put(ctx context.Context, it Item) (Stored, error) {
	return d.putItem(ctx, it, it.Seq)
}

// Replace is Put for an item that was made from the one with number old: it
// fails with a *StaleError if the network has a newer one than that, even
// with a lower number than the item to put.
func (d *DHT) Replace(ctx context.Context, it Item, old int64) (Stored, error) {
	if old >= it.Seq {
		return Stored{}, ErrInvalid
	}
	return d.putItem(ctx, it, old)
}

func (d *DHT) putItem(ctx context.Context, it Item, last int64) (Stored, error) {
	if err := it.Verify(); err != nil {
		return Stored{}, err
	}
	target := Target(it.Key, it.Salt)
	best := newest{key: it.Key, salt: it.Salt}
	p, err := d.places(ctx, goal{target: target, got: func(r reply) { best.offer(r) }}, it.Sig)
	if err != nil {
		return Stored{}, err
	}
	again := false
	if o := best.item; o != nil {
		again = o.Seq == it.Seq && bytes.Equal(o.Value, it.Value)
		if !again && (o.Seq > last || o.Seq == it.Seq) {
			return Stored{}, &StaleError{Seq: o.Seq}
		}
	}
	args := dict{"k": text([]byte(it.Key)), argSeq: number(it.Seq), "sig": text(it.Sig), "v": encoded(it.Value)}
	if len(it.Salt) > 0 {
		args["salt"] = text(it.Salt)
	}
	s, late, err := d.put(ctx, p, args)
	if err != nil { // no node took it
		if !again && late > 0 {
			return Stored{}, &StaleError{Seq: it.Seq}
		}
		return Stored{}, err
	}
	if !again && late > s.IPv4+s.IPv6 {
		return s, &StaleError{Seq: it.Seq} // another writer was faster
	}
	return s, nil
}

// PutValue stores a value without a key and returns its place, by which
// others find it. It must be bencoded, see Bytes. For the rest it is like Put.
func (d *DHT) PutValue(ctx context.Context, value []byte) (ID, Stored, error) {
	if !validValue(value) {
		return ID{}, Stored{}, ErrInvalid
	}
	target := ValueTarget(value)
	p, err := d.places(ctx, goal{target: target}, nil)
	if err != nil {
		return target, Stored{}, err
	}
	s, _, err := d.put(ctx, p, dict{"v": encoded(value)})
	return target, s, err
}

// placement is where to store something.
type placement struct {
	nodes  [families][]*candidate
	sig    []byte // of the item, nothing for a value
	target ID
	kept   [families]bool // the network has it since less than an hour
}

// places searches both networks to the end for the nodes to store at.
func (d *DHT) places(ctx context.Context, g goal, sig []byte) (placement, error) {
	p := placement{target: g.target, sig: sig}
	g.method, g.key, g.items, g.tokens = methodGet, argTarget, true, true
	errs, err := d.each(ctx, func(i int, n *network) error {
		if p.kept[i] = n.keeps(g.target, sig); p.kept[i] {
			return nil
		}
		s, err := n.search(ctx, g)
		if err == nil {
			p.nodes[i] = s.closest()
		}
		return err
	})
	return p, cmp.Or(err, outcomeOf(errs))
}

// put stores args at all nodes found. The error is nil if one took it. The
// number is how many refused since they got another item after the search.
func (d *DHT) put(ctx context.Context, p placement, args dict) (Stored, int, error) {
	var late atomic.Int64
	taken, err := d.hand(ctx, p.nodes, func(n *network, c *candidate) error {
		a := maps.Clone(args)
		a[argToken] = text(c.token)
		if c.seq != nil && args[argSeq].kind != 0 {
			a["cas"] = number(*c.seq) // so that nothing that came since is lost
		}
		_, err := n.ask(ctx, c.Addr, methodPut, a)
		if e, ok := errors.AsType[*refusal](err); ok && (e.code == codeOtherSeq || e.code == codeLowerSeq) {
			late.Add(1)
		}
		return err
	})
	for i, n := range d.networks {
		if p.kept[i] {
			taken[i] = closestNodes
			err = nil
		} else if taken[i] == closestNodes {
			n.keep(p.target, p.sig)
		}
	}
	return storedOf(taken), int(late.Load()), err
}

// hand does give for all nodes at once and returns how many of each network
// it succeeded for. The error is nil if there was one.
func (d *DHT) hand(ctx context.Context, nodes [families][]*candidate, give func(*network, *candidate) error) ([families]int, error) {
	var taken [families]int
	var mu sync.Mutex
	var wg sync.WaitGroup
	failed := ErrNoAnswer
	for i, list := range nodes {
		for _, c := range list {
			wg.Go(func() {
				err := give(d.networks[i], c)
				mu.Lock()
				defer mu.Unlock()
				if err == nil {
					taken[i]++
				} else if !errors.Is(err, errTimeout) {
					failed = err
				}
			})
		}
	}
	wg.Wait()
	if storedOf(taken) != (Stored{}) {
		return taken, nil
	}
	return taken, cmp.Or(context.Cause(ctx), failed)
}

// kept is something that eight nodes took.
type kept struct {
	at  time.Time
	sig string
}

// keeps reports whether the network has it since less than an hour, so that
// it need not be sent again.
func (n *network) keeps(target ID, sig []byte) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	k, ok := n.kept[target]
	return ok && k.sig == string(sig) && time.Since(k.at) < renewal
}

func (n *network) keep(target ID, sig []byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for id, k := range n.kept {
		if time.Since(k.at) >= renewal {
			delete(n.kept, id)
		}
	}
	n.kept[target] = kept{time.Now(), string(sig)}
}
