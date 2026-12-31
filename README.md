# btdht

**Find torrent peers, or publish and look up small signed values, in the public
BitTorrent DHT. No server of your own needed.**

Use it when your program has to

- find who else has a torrent, without a tracker;
- let programs find each other by a public key, for example a home server whose
  address changes: it signs its address, the others look it up;
- share a few hundred bytes that anybody may read and only you can change.

It is not for private or reliable storage. Everything in the DHT is public,
nodes may forget a value early, and a lookup takes seconds. It is a client only
and does not answer other nodes, so it is no way to run a DHT node.

What you get: IPv4 and IPv6 searched together, one UDP port shared with QUIC if
you like, a cheap `Watch` for changing values, and nothing but the standard
library.

```sh
go get github.com/djylb/btdht
```

Requires Go 1.26.2.

## Signed values

```go
d := btdht.New(btdht.Config{})
defer d.Close()

// Publish. Nodes forget values: put them again after every btdht.Renewal().
item, err := btdht.Sign(privateKey, nil, time.Now().UnixMilli(), btdht.Bytes(data))
_, err = d.Put(ctx, item)

// Look up by public key.
item, err = d.Get(ctx, publicKey, nil)
data, ok := btdht.ParseBytes(item.Value)
```

To poll for changes, use `Watch`: it costs far less than repeated `Get`.

## Torrent peers

```go
for peer, err := range d.Peers(ctx, infoHash) {
	if err != nil {
		return err
	}
	connect(peer)
}
_, err = d.Announce(ctx, infoHash, port)
```

## Good to know

- Encrypt what others must not read.
- Queries are rate limited. Use one `DHT` per process.
- Save `d.State()` and pass it as `Config.State` for a faster start.

See the [API reference](https://pkg.go.dev/github.com/djylb/btdht) for the rest.

## License

[Apache-2.0](LICENSE)
