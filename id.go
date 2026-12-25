package btdht

import (
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // the protocol places everything by SHA-1
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"net/netip"
)

// ID is the ID of a node, or the place of an item or torrent among them.
type ID [sha1.Size]byte

// String is the ID in hexadecimal.
func (id ID) String() string { return hex.EncodeToString(id[:]) }

// compare orders a and b by their distance to id.
func (id ID) compare(a, b ID) int {
	for i := range id {
		if x, y := a[i]^id[i], b[i]^id[i]; x != y {
			return int(x) - int(y)
		}
	}
	return 0
}

func randomID() ID {
	var id ID
	_, _ = rand.Read(id[:]) // never fails
	return id
}

// The parts of an address that decide about the IDs of its node (BEP 42):
// whoever has few addresses gets IDs in few places.
const (
	idMask4 = 0x030f3fff
	idMask6 = 0x0103070f1f3f7fff

	idSeed      = 7 // the bits of the last byte that take part
	idSeedBits  = 3
	idFixedLast = 0xf8 // of the 21 bits that follow from the address, those in the third byte
)

// prefixFor returns the first bytes of the IDs that a node at addr may have
// whose last byte is last. Only 21 bits of them count.
func prefixFor(addr netip.Addr, last byte) uint32 {
	seed := uint64(last & idSeed)
	var b []byte
	if addr.Is4() {
		a := addr.As4()
		b = binary.BigEndian.AppendUint32(nil, binary.BigEndian.Uint32(a[:])&idMask4|uint32(seed)<<(32-idSeedBits))
	} else {
		a := addr.As16()
		b = binary.BigEndian.AppendUint64(nil, binary.BigEndian.Uint64(a[:])&idMask6|seed<<(64-idSeedBits))
	}
	return crc32.Checksum(b, crc32.MakeTable(crc32.Castagnoli))
}

// idFor makes an ID that a node at addr may have.
func idFor(addr netip.Addr) ID {
	id := randomID()
	p := binary.BigEndian.AppendUint32(nil, prefixFor(addr, id[len(id)-1]))
	id[0], id[1], id[2] = p[0], p[1], p[2]&idFixedLast|id[2]&^idFixedLast
	return id
}

// fits reports whether a node at addr may have the ID.
func (id ID) fits(addr netip.Addr) bool {
	p := binary.BigEndian.AppendUint32(nil, prefixFor(addr, id[len(id)-1]))
	return id[0] == p[0] && id[1] == p[1] && (id[2]^p[2])&idFixedLast == 0
}
