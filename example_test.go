package dhtitem_test

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net"
	"time"

	"github.com/djylb/dhtitem"
)

func Example() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := new(net.ListenConfig).ListenPacket(ctx, "udp4", ":0")
	if err != nil {
		fmt.Println(err)
		return
	}
	client, err := dhtitem.New(dhtitem.Config{Conn: conn})
	if err != nil {
		fmt.Println(err)
		return
	}
	defer func() { _ = client.Close() }()

	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		fmt.Println(err)
		return
	}
	item, err := dhtitem.Sign(private, nil, time.Now().UnixMilli(), []byte("hello"))
	if err != nil {
		fmt.Println(err)
		return
	}
	if _, err = client.Put(ctx, item); err != nil {
		fmt.Println(err)
		return
	}
	found, err := client.Get(ctx, public, nil)
	fmt.Printf("%s %v\n", found.Value, err)
}
