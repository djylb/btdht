# dhtitem

Store and find small signed items in the public BitTorrent DHT, from Go, as a
client only. An item is up to 996 bytes under an Ed25519 key, for example the
current address of a machine. There is no server to run and no account.

- Mutable items of [BEP 44](https://www.bittorrent.org/beps/bep_0044.html),
  with salt and sequence number, checked against their signature.
- A read-only node ([BEP 43](https://www.bittorrent.org/beps/bep_0043.html)):
  it answers no queries and stores nothing for others.
- Repeated polling of one item for four small packets each time.
- Easy on the network: see [below](#a-polite-client).
- Standard library only. Requires Go 1.26.

## Install

```sh
go get github.com/djylb/dhtitem
```

## Use

```go
conn, err := net.ListenPacket("udp4", ":0")
if err != nil {
	return err
}
client, err := dhtitem.New(dhtitem.Config{Conn: conn, Nodes: saved})
if err != nil {
	return err
}
defer client.Close()

// The owner of the key, again after dhtitem.Renewal(): nodes forget an item
// after about two hours.
item, err := dhtitem.Sign(privateKey, nil, time.Now().UnixMilli(), value)
if err != nil {
	return err
}
stored, err := client.Put(ctx, item)

// Anybody with the public key.
item, err = client.Get(ctx, publicKey, nil)

// Whoever waits for a change, for example once a minute.
watcher := client.Watch(publicKey, nil)
item, err = watcher.Poll(ctx) // ErrNotFound: nothing new
```

`Put` fails with a `*StaleError` when the network has a newer item. Sign
again with a number above its `Seq`.

`client.Nodes()` returns nodes that answered. Save them and pass them as
`Config.Nodes` next time: the client then starts without the public
bootstrap nodes.

## A polite client

A client that only asks lives on the work of others, so it keeps to limits:

- It marks its queries as read-only, so that nobody stores it as a node.
- At most 32 queries are in flight and, after a burst of 100, ten a second
  are sent, for all calls of a client together. Use one client per process.
- A search asks at most 256 nodes. A node that does not answer is left alone
  for an hour. After a search that nobody answered, the next ones wait.
- An unchanged item is sent again after an hour at the earliest, and
  `Renewal` adds a random part so that many programs do not send at once.
- It looks only for the items it is asked for and never walks the network.

## What to know

- The DHT is public. The nodes asked see your address and the key you look
  for, and anyone can read an item found. Encrypt the value, and derive the
  key from a shared secret if nobody else is to find it.
- Nothing is guaranteed: nodes leave and may drop an item early.
- A search takes a few seconds and typically some dozens of small packets.
- Only the IPv4 DHT is used. A network that blocks UDP gives `ErrNoAnswer`.
- This is BitTorrent traffic, which some networks detect, block or forbid. Let
  the user of a program decide. A client that is only created sends nothing
  and resolves no name; the first search does.

## License

[Apache-2.0](LICENSE)
