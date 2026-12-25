package btdht

import (
	"encoding/binary"
	"net/netip"
	"slices"
)

// The queries of BEP 5 and BEP 44, and their arguments.
const (
	methodPing     = "ping"
	methodFindNode = "find_node"
	methodGet      = "get"
	methodPut      = "put"
	methodGetPeers = "get_peers"
	methodAnnounce = "announce_peer"

	argTarget = "target"
	argHash   = "info_hash"
	argToken  = "token"
	argSeq    = "seq"
)

// Codes of refusals.
const (
	codeUnknownMethod = 204
	codeOtherSeq      = 301 // the item has not the number that "cas" named
	codeLowerSeq      = 302 // the item has a higher number
)

const portLen = 2

// appendQuery writes a query. It is marked read-only (BEP 43): this node
// answers none, so nobody need remember it.
func appendQuery(tid, method string, id ID, args dict) []byte {
	args["id"] = text(id[:])
	return appendValue(nil, table(dict{
		"a": table(args), "q": text(method), "ro": number(1), "t": text(tid), "y": text("q"),
	}))
}

// reply is an answer or, with code set, a refusal.
type reply struct {
	body dict
	tid  string
	seen netip.AddrPort // the address the node says the query came from
	id   ID
	code int64
}

// parseReply reads a packet. It fails for whatever is not an answer,
// queries of other nodes included.
func parseReply(packet []byte) (reply, error) {
	v, err := parseValue(packet, false)
	if err != nil {
		return reply{}, err
	}
	r := reply{tid: string(v.dict["t"].str), body: v.dict["r"].dict}
	if at, ok := parseEndpoint(v.dict["ip"].str); ok {
		r.seen = at
	}
	switch string(v.dict["y"].str) {
	case "e":
		r.code = -1 // for a list without one
		if e := v.dict["e"].list; len(e) > 0 && e[0].num != 0 {
			r.code = e[0].num
		}
		return r, nil
	case "r":
		id := r.body["id"].str
		if len(id) != len(ID{}) {
			return reply{}, errBencode
		}
		r.id = ID(id)
		return r, nil
	default:
		return reply{}, errBencode
	}
}

// parseEndpoint reads an address and port in 6 or 18 bytes.
func parseEndpoint(b []byte) (netip.AddrPort, bool) {
	n := len(b) - portLen
	if n < 0 {
		return netip.AddrPort{}, false
	}
	a, ok := netip.AddrFromSlice(b[:n])
	return netip.AddrPortFrom(a.Unmap(), binary.BigEndian.Uint16(b[n:])), ok
}

func appendEndpoint(b []byte, a netip.AddrPort) []byte {
	return binary.BigEndian.AppendUint16(append(b, a.Addr().AsSlice()...), a.Port())
}

// Node is a node of the DHT.
type Node struct {
	Addr netip.AddrPort
	ID   ID
}

// parseNodes reads the contacts of a "nodes" or "nodes6", whose addresses
// are of addrLen bytes. What is left over at the end is ignored.
func parseNodes(b []byte, addrLen int) []Node {
	var out []Node
	size := len(ID{}) + addrLen + portLen
	for c := range slices.Chunk(b, size) {
		if len(c) < size {
			break
		}
		if a, ok := parseEndpoint(c[len(ID{}):]); ok {
			out = append(out, Node{a, ID(c)})
		}
	}
	return out
}

// minPacket is less than the shortest message has.
const minPacket = 20

// Match reports whether a packet looks like one of the DHT. It is for a
// socket that serves another protocol as well: give the packets it matches
// to the PacketConn of the DHT. A packet of random bytes matches once in two
// thousand million times.
//
// The packets of the DHT begin with a byte that QUIC uses too, so ask Match
// before a QUIC implementation sees the packet.
func Match(packet []byte) bool {
	n := len(packet)
	return n >= minPacket && packet[0] == 'd' && (packet[1] == '1' || packet[1] == '2') && packet[2] == ':' && packet[n-1] == 'e'
}
