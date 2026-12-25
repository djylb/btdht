// Package dhtitem stores and finds small signed items in the public
// BitTorrent DHT (BEP 5, mutable items of BEP 44), as a client only: it
// answers no queries and stores nothing for others (BEP 43).
//
// An item is a value of up to MaxValue bytes under an Ed25519 public key and
// an optional salt. Whoever holds the private key can replace it with one of
// a higher sequence number, and whoever knows the public key can find it.
// Nodes forget an item about two hours after the last Put, so its owner
// puts it again every hour.
//
// A Client owns one UDP socket. Get and Put search the network each time. A
// Watcher asks for one item again and again at little cost.
//
// Everything in the DHT is public: the nodes asked see the address of the
// client and what it looks for. Encrypt what others must not read, and
// derive the key pair from a secret if they must not find it.
//
// Only the IPv4 DHT is used.
package dhtitem
