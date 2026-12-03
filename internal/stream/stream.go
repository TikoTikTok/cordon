// Package stream rebuilds a connection from captured packets and decodes the
// HTTP messages carried in it.
package stream

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"time"
)

// Chunk is a piece of one direction of a connection, in order. Gap means
// bytes are missing before it. (Same shape as tlsdec.Chunk.)
type Chunk struct {
	T    time.Time
	Data []byte
	Gap  bool
}

// Seg is one captured packet of the connection (a raw IPv4 packet).
type Seg struct {
	T   time.Time
	Raw []byte
}

type Conn struct {
	Proto      string    `json:"proto"`
	Client     string    `json:"client"`
	Server     string    `json:"server"`
	ServerPort int       `json:"serverPort"`
	Packets    int       `json:"packets"`
	Bytes      int       `json:"bytes"`
	First      time.Time `json:"first"`
	Last       time.Time `json:"last"`
	Opened     bool      `json:"opened"` // the SYN was captured
	Closed     string    `json:"closed"` // "FIN", "RST" or ""
	Retrans    int       `json:"retrans"`
	Gaps       int       `json:"gaps"`

	ClientData []Chunk `json:"-"`
	ServerData []Chunk `json:"-"`
}

type seg struct {
	t       time.Time
	src     netip.AddrPort
	seq     uint32
	flags   byte
	payload []byte
}

func parse(raw []byte) (s seg, proto byte, ok bool) {
	if len(raw) < 20 || raw[0]>>4 != 4 {
		return
	}
	ihl := int(raw[0]&0x0F) * 4
	total := int(binary.BigEndian.Uint16(raw[2:]))
	if total > len(raw) || total < ihl {
		total = len(raw)
	}
	if ihl < 20 || total < ihl+8 || binary.BigEndian.Uint16(raw[6:])&0x3FFF != 0 {
		return
	}
	proto = raw[9]
	src := netip.AddrFrom4([4]byte(raw[12:16]))
	l4 := raw[ihl:total]
	sp := binary.BigEndian.Uint16(l4)
	s.src = netip.AddrPortFrom(src, sp)
	switch proto {
	case 6:
		if len(l4) < 20 {
			return
		}
		hl := int(l4[12]>>4) * 4
		if hl < 20 || hl > len(l4) {
			return
		}
		s.seq, s.flags, s.payload = binary.BigEndian.Uint32(l4[4:]), l4[13], l4[hl:]
	case 17:
		s.payload = l4[8:]
	default:
		return
	}
	return s, proto, true
}

func dstOf(raw []byte) netip.AddrPort {
	ihl := int(raw[0]&0x0F) * 4
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte(raw[16:20])), binary.BigEndian.Uint16(raw[ihl+2:]))
}

var wellKnown = map[uint16]bool{20: true, 21: true, 22: true, 23: true, 25: true, 53: true, 67: true, 80: true, 110: true, 123: true, 143: true,
	389: true, 443: true, 445: true, 465: true, 587: true, 636: true, 853: true, 993: true, 995: true, 1433: true, 1883: true, 1900: true,
	3306: true, 3389: true, 5353: true, 5432: true, 5900: true, 6379: true, 8080: true, 8443: true}

// Build rebuilds the connection the packets belong to.
func Build(segs []Seg) *Conn {
	c := &Conn{}
	var all []seg
	var client, server netip.AddrPort
	var proto byte
	for _, x := range segs {
		s, p, ok := parse(x.Raw)
		if !ok {
			continue
		}
		s.t, proto = x.T, p
		all = append(all, s)
		c.Packets++
		c.Bytes += len(x.Raw)
		if c.First.IsZero() || s.t.Before(c.First) {
			c.First = s.t
		}
		if s.t.After(c.Last) {
			c.Last = s.t
		}
		if p == 6 && s.flags&0x12 == 0x02 {
			client, server = s.src, dstOf(x.Raw)
			c.Opened = true
		}
		if p == 6 && s.flags&0x12 == 0x12 && !client.IsValid() {
			server, client = s.src, dstOf(x.Raw)
		}
		if p == 6 && s.flags&0x04 != 0 {
			c.Closed = "RST"
		} else if p == 6 && s.flags&0x01 != 0 && c.Closed == "" {
			c.Closed = "FIN"
		}
	}
	if len(all) == 0 {
		return c
	}
	if !client.IsValid() {
		a := all[0].src
		var b netip.AddrPort
		for _, x := range segs {
			if s, _, ok := parse(x.Raw); ok && s.src == a {
				b = dstOf(x.Raw)
				break
			}
		}
		// The side on a well-known (or lower) port is the server.
		client, server = a, b
		if wellKnown[a.Port()] && !wellKnown[b.Port()] || (wellKnown[a.Port()] == wellKnown[b.Port()] && a.Port() < b.Port()) {
			client, server = b, a
		}
	}
	c.Client, c.Server, c.ServerPort = client.String(), server.String(), int(server.Port())
	c.Proto = map[byte]string{6: "TCP", 17: "UDP"}[proto]
	var up, down []seg
	for _, s := range all {
		if s.src == client {
			up = append(up, s)
		} else {
			down = append(down, s)
		}
	}
	if proto == 17 {
		for _, s := range up {
			c.ClientData = append(c.ClientData, Chunk{T: s.t, Data: s.payload})
		}
		for _, s := range down {
			c.ServerData = append(c.ServerData, Chunk{T: s.t, Data: s.payload})
		}
		return c
	}
	var r1, g1, r2, g2 int
	c.ClientData, r1, g1 = reassemble(up)
	c.ServerData, r2, g2 = reassemble(down)
	c.Retrans, c.Gaps = r1+r2, g1+g2
	return c
}

// reassemble orders one direction of a TCP connection by sequence number,
// drops retransmitted bytes and marks holes.
func reassemble(segs []seg) (out []Chunk, retrans, gaps int) {
	if len(segs) == 0 {
		return
	}
	base, haveSyn := segs[0].seq, false
	for _, s := range segs {
		if s.flags&0x02 != 0 {
			base, haveSyn = s.seq+1, true
			break
		}
	}
	if !haveSyn { // earliest sequence number seen, allowing for wraparound
		for _, s := range segs {
			if len(s.payload) > 0 && int32(s.seq-base) < 0 {
				base = s.seq
			}
		}
	}
	type piece struct {
		rel  int64
		t    time.Time
		data []byte
	}
	var ps []piece
	for _, s := range segs {
		if len(s.payload) == 0 {
			continue
		}
		ps = append(ps, piece{int64(int32(s.seq - base)), s.t, s.payload})
	}
	sort.SliceStable(ps, func(i, j int) bool { return ps[i].rel < ps[j].rel })
	var next int64
	for _, p := range ps {
		end := p.rel + int64(len(p.data))
		if end <= next {
			retrans++
			continue
		}
		gap := false
		if p.rel > next {
			gap = true
			gaps++
		} else if p.rel < next {
			p.data = p.data[next-p.rel:]
		}
		out = append(out, Chunk{T: p.t, Data: p.data, Gap: gap})
		next = end
	}
	return
}

// Join concatenates chunks, capped at max bytes, and reports whether data
// is missing or was cut.
func Join(cs []Chunk, max int) (b []byte, gap, cut bool) {
	for _, c := range cs {
		if c.Gap {
			gap = true
		}
		if len(b)+len(c.Data) > max {
			return append(b, c.Data[:max-len(b)]...), gap, true
		}
		b = append(b, c.Data...)
	}
	return b, gap, false
}

func (c *Conn) String() string { return fmt.Sprintf("%s %s → %s", c.Proto, c.Client, c.Server) }
