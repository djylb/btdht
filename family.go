package btdht

import (
	"net/netip"
	"slices"
)

// family is what differs between the DHT of IPv4 and that of IPv6 (BEP 32).
// They are networks of their own: nodes of one name none of the other, and
// what is stored in one is not found in the other.
type family struct {
	nodes   string // the key of contacts in answers
	local   string // the address of a socket of our own
	network string // its network
	addrLen int
	site    int            // the bits of an address that tell one site from another
	public  netip.Prefix   // where nodes can be
	never   []netip.Prefix // and where not, inside of it
}

const families = 2

func newFamilies() [families]family {
	return [families]family{
		{
			nodes: "nodes", network: "udp4", local: "0.0.0.0:0", addrLen: 4, site: 32,
			public: netip.MustParsePrefix("0.0.0.0/0"),
			never: prefixes(
				"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
				"192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
				"224.0.0.0/3", // multicast, reserved and broadcast
			),
		},
		{
			nodes: "nodes6", network: "udp6", local: "[::]:0", addrLen: 16, site: 64,
			public: netip.MustParsePrefix("2000::/3"),
			never: prefixes(
				"2001::/23",                  // Teredo and other protocols
				"2001:db8::/32", "3fff::/20", // documentation
				"2002::/16", // 6to4
			),
		},
	}
}

func prefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, p := range s {
		out[i] = netip.MustParsePrefix(p)
	}
	return out
}

// usable reports whether a can be the address of a node. Nodes name others,
// and must not lead this one into its own network or send it to a stranger
// who cannot be a node.
func (f *family) usable(a netip.AddrPort) bool {
	ip := a.Addr()
	return a.Port() != 0 && ip.Zone() == "" && f.public.Contains(ip) &&
		!slices.ContainsFunc(f.never, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// siteOf is the network of a that counts as one node: who has an IPv6
// address has all the others of its /64.
func (f *family) siteOf(a netip.Addr) netip.Prefix {
	p, _ := a.Prefix(f.site)
	return p
}
