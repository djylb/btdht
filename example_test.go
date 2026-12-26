package btdht_test

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"time"

	"github.com/djylb/btdht"
)

func Example() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	d := btdht.New(btdht.Config{})
	defer func() { _ = d.Close() }()

	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		fmt.Println(err)
		return
	}
	item, err := btdht.Sign(private, nil, time.Now().UnixMilli(), btdht.Bytes([]byte("hello")))
	if err != nil {
		fmt.Println(err)
		return
	}
	if _, err = d.Put(ctx, item); err != nil {
		fmt.Println(err)
		return
	}
	found, err := d.Get(ctx, public, nil)
	if err != nil {
		fmt.Println(err)
		return
	}
	value, _ := btdht.ParseBytes(found.Value)
	fmt.Printf("%s\n", value)
}
