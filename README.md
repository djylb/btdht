# btdht

BitTorrent DHT client for Go. Find torrent peers, or store and look up small
signed values (BEP 44), without running a server.

- IPv4 and IPv6 at once
- Can share a UDP port with QUIC
- Client only: it does not serve other nodes
- Standard library only

```sh
go get github.com/djylb/btdht
```

Requires Go 1.26.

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

- Everything in the DHT is public. Encrypt private data.
- Nodes may drop values early; delivery is not guaranteed.
- Queries are rate limited. Use one `DHT` per process.
- Save `d.State()` and pass it as `Config.State` for a faster start.

See the [API reference](https://pkg.go.dev/github.com/djylb/btdht) for the rest.

## License

[Apache-2.0](LICENSE)
