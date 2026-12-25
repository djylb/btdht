// Package btdht is a client of the BitTorrent DHT (BEP 5), in the networks of
// IPv4 and IPv6 (BEP 32). It answers no queries and stores nothing for others
// (BEP 43).
//
// An item (BEP 44) is a bencoded value of up to MaxValue bytes under an
// Ed25519 public key and an optional salt. Whoever holds the private key can
// replace it with one of a higher sequence number, and whoever knows the
// public key can find it. Nodes forget it about two hours after the last Put,
// so its owner puts it again after each Renewal.
//
// One DHT serves the whole program. It does nothing before it is first used,
// and nothing between its calls. Get and Put search both networks each time.
// A Watcher asks for one item again and again at little cost.
//
// Peers and Announce are what BitTorrent uses the DHT for. Closest and Ping
// ask for nodes.
//
// Everything in the DHT is public: the nodes asked see the address of the
// client and what it looks for. Encrypt what others must not read, and
// derive the key pair from a secret if they must not find it.
package btdht
