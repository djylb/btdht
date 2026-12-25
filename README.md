# btdht

A client of the public BitTorrent DHT for Go. Store and find small signed
items there, for example the current address of a machine, or the peers of a
torrent. There is no server to run and no account.

- Items of [BEP 44](https://www.bittorrent.org/beps/bep_0044.html): signed ones
  that their owner can replace, and plain values. Everything found is checked.
- The peers of a torrent, found and announced
  ([BEP 5](https://www.bittorrent.org/beps/bep_0005.html)).
- The DHT of IPv4 and that of IPv6 at once
  ([BEP 32](https://www.bittorrent.org/beps/bep_0032.html)).
- Repeated polling of one item for four small packets each time.
- The external address of the socket, as other nodes see it.
- Can share its UDP port with another protocol such as QUIC.
- Easy on the network: see [below](#a-polite-client).
- Standard library only. Requires Go 1.26.

## Install

```sh
go get github.com/djylb/btdht
```

## Use

```go
d := btdht.New(btdht.Config{State: saved}) // the zero Config works too
defer d.Close()

// The owner of the key, again after btdht.Renewal(): nodes forget an item
// after about two hours.
item, err := btdht.Sign(privateKey, nil, time.Now().UnixMilli(), btdht.Bytes(value))
if err != nil {
	return err
}
stored, err := d.Put(ctx, item) // stored.IPv4, stored.IPv6: how many nodes took it

// Anybody with the public key.
item, err = d.Get(ctx, publicKey, nil)
value, ok := btdht.ParseBytes(item.Value)

// Whoever waits for a change, for example once a minute.
watcher := d.Watch(publicKey, nil)
item, err = watcher.Poll(ctx) // ErrNotFound: nothing new
```

`Put` fails with a `*StaleError` when either network has a newer item. Sign
again with a number above its `Seq`. `Replace` also fails when the item has
changed since it was read.

`d.State()` returns the nodes known. Save it and pass it as `Config.State`
next time: the client then starts without the public bootstrap nodes.

### Peers of a torrent

```go
for peer, err := range d.Peers(ctx, infoHash) { // as they are found
	if err != nil {
		return err
	}
	connect(peer)
}
stored, err := d.Announce(ctx, infoHash, port) // 0 for the port of the DHT
```

`Closest` finds the nodes around an ID, and `Ping` asks one for its ID.

### Share a port

Give `Config.Conns` a `net.PacketConn` that reads only the packets for which
`btdht.Match` is true, and whose `Close` leaves the socket open. QUIC uses the
same first byte, so ask `Match` before QUIC sees a packet.

## A polite client

A client that only asks lives on the work of others, so it keeps to limits,
for all calls and both networks together:

- It marks its queries as read-only, so that nobody stores it as a node.
- At most 32 queries are in flight and, after a burst of 100, ten a second
  are sent. One node gets at most ten in ten seconds. Use one client per
  process.
- A search asks at most 128 nodes of each network. A node that does not
  answer is left alone for an hour. After a search that nobody answered, the
  next ones wait.
- An unchanged item is sent again after an hour at the earliest, and
  `Renewal` adds a random part so that many programs do not send at once.
- It looks only for what it is asked for and never walks the network.

## What to know

- The DHT is public. The nodes asked see your address and the key you look
  for, and anyone can read an item found. Encrypt the value, and derive the
  key from a shared secret if nobody else is to find it.
- Nothing is guaranteed: nodes leave and may drop an item early.
- A search takes a few seconds and typically some dozens of small packets.
- A network that blocks UDP gives `ErrNoAnswer`. So does one whose name server
  gives wrong addresses for the bootstrap nodes, as some do: set
  `Config.Lookup` to resolve them another way, or start from a saved state.
- This is BitTorrent traffic, which some networks detect, block or forbid. Let
  the user of a program decide. A client that is only created opens no socket,
  sends nothing and resolves no name; the first call does.

## License

[Apache-2.0](LICENSE)
