// Package dns is a minimal resolver for an isolated segment: it answers local
// names, blocks listed domains, and only forwards upstream when allowed.
package dns

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Config struct {
	Forward   bool
	Upstreams []string
	Sinkhole  netip.Addr
	Blocklist []string
	// Resolve looks up a local name (lower case, no trailing dot).
	Resolve func(name string) (netip.Addr, bool)
	// OnAnswer is told every address a forwarded answer contained.
	OnAnswer func(name string, ip netip.Addr)
}

type Stats struct {
	Queries   uint64 `json:"queries"`
	Local     uint64 `json:"local"`
	Forwarded uint64 `json:"forwarded"`
	Blocked   uint64 `json:"blocked"`
	Sinkholed uint64 `json:"sinkholed"`
	Refused   uint64 `json:"refused"`
	Failed    uint64 `json:"failed"`
}

type Query struct {
	Time   time.Time `json:"t"`
	Client string    `json:"client"`
	Name   string    `json:"name"`
	Type   string    `json:"type"`
	Result string    `json:"result"`
}

type Server struct {
	cfg    atomic.Pointer[Config]
	mu     sync.Mutex
	udp    *net.UDPConn
	tcp    net.Listener
	stats  Stats
	recent []Query
}

func New() *Server {
	s := &Server{}
	s.cfg.Store(&Config{})
	return s
}

func (s *Server) SetConfig(c Config) { s.cfg.Store(&c) }

func (s *Server) Start(bind netip.Addr, port int) error {
	var udp *net.UDPConn
	var err error
	for i := 0; i < 12; i++ {
		udp, err = net.ListenUDP("udp4", &net.UDPAddr{IP: bind.AsSlice(), Port: port})
		if err == nil {
			break
		}
		time.Sleep(700 * time.Millisecond)
	}
	if err != nil {
		return fmt.Errorf("cannot listen on %s:%d: %w", bind, port, err)
	}
	tcp, err := net.Listen("tcp4", netip.AddrPortFrom(bind, uint16(port)).String())
	if err != nil {
		tcp = nil // UDP alone is enough for nearly every client
	}
	s.mu.Lock()
	s.udp, s.tcp = udp, tcp
	s.mu.Unlock()
	go s.serveUDP(udp)
	if tcp != nil {
		go s.serveTCP(tcp)
	}
	return nil
}

func (s *Server) Stop() {
	s.mu.Lock()
	u, t := s.udp, s.tcp
	s.udp, s.tcp = nil, nil
	s.mu.Unlock()
	if u != nil {
		_ = u.Close()
	}
	if t != nil {
		_ = t.Close()
	}
}

func (s *Server) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.udp != nil
}

func (s *Server) Stats() (Stats, []Query) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats, append([]Query{}, s.recent...)
}

func (s *Server) serveUDP(c *net.UDPConn) {
	buf := make([]byte, 4096)
	for {
		n, from, err := c.ReadFromUDP(buf)
		if err != nil {
			return
		}
		msg := append([]byte(nil), buf[:n]...)
		go func() {
			if resp := s.Handle(msg, from.IP.String(), false); resp != nil {
				_, _ = c.WriteToUDP(resp, from)
			}
		}()
	}
}

func (s *Server) serveTCP(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(8 * time.Second))
			msg, err := readFramed(c)
			if err != nil {
				return
			}
			host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
			if resp := s.Handle(msg, host, true); resp != nil {
				_ = writeFramed(c, resp)
			}
		}()
	}
}

func readFramed(r io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(r, msg)
	return msg, err
}

func writeFramed(w io.Writer, msg []byte) error {
	out := binary.BigEndian.AppendUint16(make([]byte, 0, len(msg)+2), uint16(len(msg)))
	_, err := w.Write(append(out, msg...))
	return err
}

func parseQuestion(msg []byte) (name string, qtype uint16, end int, ok bool) {
	if len(msg) < 17 || msg[2]&0x80 != 0 || binary.BigEndian.Uint16(msg[4:6]) != 1 {
		return
	}
	var labels []string
	off := 12
	for {
		if off >= len(msg) {
			return
		}
		l := int(msg[off])
		off++
		if l == 0 {
			break
		}
		if l&0xC0 != 0 || off+l > len(msg) {
			return
		}
		labels = append(labels, string(msg[off:off+l]))
		off += l
	}
	if off+4 > len(msg) {
		return
	}
	return strings.ToLower(strings.Join(labels, ".")), binary.BigEndian.Uint16(msg[off : off+2]), off + 4, true
}

func answer(msg []byte, end int, rcode byte, ips ...netip.Addr) []byte {
	out := make([]byte, end, end+16*len(ips))
	copy(out, msg[:end])
	out[2] = 0x84 | (msg[2] & 0x79) // response, authoritative, keep opcode + RD
	out[3] = 0x80 | rcode           // recursion available
	binary.BigEndian.PutUint16(out[6:8], uint16(len(ips)))
	out[8], out[9], out[10], out[11] = 0, 0, 0, 0
	for _, ip := range ips {
		out = append(out, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4)
		out = append(out, ip.AsSlice()...)
	}
	return out
}

func typeName(t uint16) string {
	switch t {
	case 1:
		return "A"
	case 28:
		return "AAAA"
	case 12:
		return "PTR"
	case 5:
		return "CNAME"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 33:
		return "SRV"
	case 65:
		return "HTTPS"
	}
	return fmt.Sprintf("TYPE%d", t)
}

func blocked(name string, list []string) bool {
	for _, b := range list {
		if name == b || strings.HasSuffix(name, "."+b) {
			return true
		}
	}
	return false
}

// Handle answers one DNS message. It is exported for tests.
func (s *Server) Handle(msg []byte, client string, tcp bool) []byte {
	name, qtype, end, ok := parseQuestion(msg)
	if !ok {
		return nil
	}
	cfg := s.cfg.Load()
	const nxdomain, refused, servfail = 3, 5, 2
	var resp []byte
	var result string
	count := func(f func(*Stats)) { s.mu.Lock(); f(&s.stats); s.mu.Unlock() }

	local, isLocal := netip.Addr{}, false
	if cfg.Resolve != nil {
		local, isLocal = cfg.Resolve(name)
	}
	switch {
	case blocked(name, cfg.Blocklist):
		resp, result = answer(msg, end, nxdomain), "blocked"
		count(func(st *Stats) { st.Blocked++ })
	case isLocal:
		if qtype == 1 || qtype == 255 {
			resp = answer(msg, end, 0, local)
		} else {
			resp = answer(msg, end, 0)
		}
		result = "local " + local.String()
		count(func(st *Stats) { st.Local++ })
	case cfg.Forward && len(cfg.Upstreams) > 0:
		if r := forward(msg, cfg.Upstreams, tcp); r != nil {
			resp, result = r, "forwarded"
			if cfg.OnAnswer != nil {
				for _, ip := range answersA(r) {
					cfg.OnAnswer(name, ip)
				}
			}
			count(func(st *Stats) { st.Forwarded++ })
		} else {
			resp, result = answer(msg, end, servfail), "upstream failed"
			count(func(st *Stats) { st.Failed++ })
		}
	case cfg.Sinkhole.IsValid():
		if qtype == 1 || qtype == 255 {
			resp = answer(msg, end, 0, cfg.Sinkhole)
		} else {
			resp = answer(msg, end, 0)
		}
		result = "sinkhole " + cfg.Sinkhole.String()
		count(func(st *Stats) { st.Sinkholed++ })
	default:
		resp, result = answer(msg, end, nxdomain), "refused (isolated)"
		count(func(st *Stats) { st.Refused++ })
	}

	s.mu.Lock()
	s.stats.Queries++
	s.recent = append(s.recent, Query{Time: time.Now(), Client: client, Name: name, Type: typeName(qtype), Result: result})
	if len(s.recent) > 200 {
		s.recent = s.recent[len(s.recent)-200:]
	}
	s.mu.Unlock()
	return resp
}

// answersA extracts the A records of a DNS response.
func answersA(msg []byte) []netip.Addr {
	if len(msg) < 12 {
		return nil
	}
	qd, an := int(binary.BigEndian.Uint16(msg[4:6])), int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	skipName := func() bool {
		for off < len(msg) {
			l := int(msg[off])
			if l == 0 {
				off++
				return true
			}
			if l&0xC0 == 0xC0 {
				off += 2
				return true
			}
			off += 1 + l
		}
		return false
	}
	for i := 0; i < qd; i++ {
		if !skipName() {
			return nil
		}
		off += 4
	}
	var out []netip.Addr
	for i := 0; i < an && i < 32; i++ {
		if !skipName() || off+10 > len(msg) {
			break
		}
		typ, rdlen := binary.BigEndian.Uint16(msg[off:off+2]), int(binary.BigEndian.Uint16(msg[off+8:off+10]))
		off += 10
		if off+rdlen > len(msg) {
			break
		}
		if typ == 1 && rdlen == 4 {
			out = append(out, netip.AddrFrom4([4]byte(msg[off:off+4])))
		}
		off += rdlen
	}
	return out
}

func forward(msg []byte, upstreams []string, tcp bool) []byte {
	for _, up := range upstreams {
		addr := net.JoinHostPort(up, "53")
		if strings.Contains(up, ":") {
			addr = up // already host:port (used by tests)
		}
		network := "udp4"
		if tcp {
			network = "tcp4"
		}
		c, err := net.DialTimeout(network, addr, 2*time.Second)
		if err != nil {
			continue
		}
		_ = c.SetDeadline(time.Now().Add(2500 * time.Millisecond))
		var resp []byte
		if tcp {
			if writeFramed(c, msg) == nil {
				resp, err = readFramed(c)
			}
		} else if _, err = c.Write(msg); err == nil {
			buf := make([]byte, 4096)
			var n int
			if n, err = c.Read(buf); err == nil {
				resp = buf[:n]
			}
		}
		_ = c.Close()
		if err == nil && len(resp) >= 12 {
			return resp
		}
	}
	return nil
}
