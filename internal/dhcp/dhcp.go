// Package dhcp is a small authoritative DHCPv4 server bound to one adapter.
package dhcp

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	msgDiscover = 1
	msgOffer    = 2
	msgRequest  = 3
	msgDecline  = 4
	msgAck      = 5
	msgNak      = 6
	msgRelease  = 7
	msgInform   = 8

	optMask      = 1
	optRouter    = 3
	optDNS       = 6
	optHostname  = 12
	optDomain    = 15
	optBroadcast = 28
	optReqIP     = 50
	optLease     = 51
	optMsgType   = 53
	optServerID  = 54
	optRenew     = 58
	optRebind    = 59
)

var magic = []byte{99, 130, 83, 99}

type Device struct {
	IP      netip.Addr // reserved address; zero when none
	Blocked bool
	Name    string
}

type Config struct {
	ServerIP  netip.Addr
	Subnet    netip.Prefix
	PoolStart netip.Addr
	PoolEnd   netip.Addr
	Lease     time.Duration
	Router    netip.Addr // zero = do not advertise a gateway
	DNS       []netip.Addr
	Domain    string
	KnownOnly bool
	Devices   map[string]Device // by MAC
}

type Lease struct {
	MAC      string    `json:"mac"`
	IP       string    `json:"ip"`
	Hostname string    `json:"hostname"`
	State    string    `json:"state"` // offered | active
	Static   bool      `json:"static"`
	Start    time.Time `json:"start"`
	Expires  time.Time `json:"expires"`
}

type Stats struct {
	Discover uint64 `json:"discover"`
	Offer    uint64 `json:"offer"`
	Request  uint64 `json:"request"`
	Ack      uint64 `json:"ack"`
	Nak      uint64 `json:"nak"`
	Ignored  uint64 `json:"ignored"`
}

type Server struct {
	mu       sync.Mutex
	cfg      Config
	leases   map[string]*Lease // by MAC
	declined map[netip.Addr]time.Time
	path     string
	log      func(level, msg string)
	conn     *net.UDPConn
	stats    Stats
	warned   map[string]time.Time

	// ClientPort and ReplyToSender exist for loopback testing.
	ClientPort    int
	ReplyToSender bool
	now           func() time.Time
}

func New(leasePath string, log func(level, msg string)) *Server {
	s := &Server{leases: map[string]*Lease{}, declined: map[netip.Addr]time.Time{}, path: leasePath,
		log: log, warned: map[string]time.Time{}, ClientPort: 68, now: time.Now}
	if b, err := os.ReadFile(leasePath); err == nil {
		var ls []*Lease
		if json.Unmarshal(b, &ls) == nil {
			for _, l := range ls {
				if l.State == "active" {
					s.leases[l.MAC] = l
				}
			}
		}
	}
	return s
}

func (s *Server) logf(level, f string, a ...any) {
	if s.log != nil {
		s.log(level, fmt.Sprintf(f, a...))
	}
}

func (s *Server) SetConfig(c Config) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg = c
	for mac, l := range s.leases {
		ip, err := netip.ParseAddr(l.IP)
		if err != nil || !c.Subnet.Contains(ip) {
			delete(s.leases, mac)
		}
	}
	s.save()
}

func (s *Server) save() {
	if s.path == "" {
		return
	}
	ls := make([]*Lease, 0, len(s.leases))
	for _, l := range s.leases {
		ls = append(ls, l)
	}
	sort.Slice(ls, func(i, j int) bool { return ls[i].MAC < ls[j].MAC })
	if b, err := json.MarshalIndent(ls, "", "  "); err == nil {
		_ = os.WriteFile(s.path, b, 0o600)
	}
}

// Start binds to the adapter address. The address may still be tentative
// right after it was assigned, so binding is retried for a few seconds.
func (s *Server) Start(bind netip.Addr, port int) error {
	var conn *net.UDPConn
	var err error
	for i := 0; i < 12; i++ {
		conn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: bind.AsSlice(), Port: port})
		if err == nil {
			break
		}
		time.Sleep(700 * time.Millisecond)
	}
	if err != nil {
		return fmt.Errorf("cannot listen on %s:%d: %w", bind, port, err)
	}
	s.mu.Lock()
	s.conn = conn
	s.mu.Unlock()
	go s.serve(conn)
	return nil
}

func (s *Server) Stop() {
	s.mu.Lock()
	c := s.conn
	s.conn = nil
	s.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
}

func (s *Server) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conn != nil
}

func (s *Server) serve(conn *net.UDPConn) {
	buf := make([]byte, 1500)
	for {
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		resp, dst := s.Handle(buf[:n])
		if resp == nil {
			continue
		}
		to := &net.UDPAddr{IP: dst.AsSlice(), Port: s.ClientPort}
		if s.ReplyToSender {
			to = from
		} else if dst == s.giaddr(buf[:n]) && dst.IsValid() {
			to.Port = 67
		}
		_, _ = conn.WriteToUDP(resp, to)
	}
}

func (s *Server) giaddr(req []byte) netip.Addr {
	if len(req) < 28 {
		return netip.Addr{}
	}
	a := netip.AddrFrom4([4]byte(req[24:28]))
	if a.IsUnspecified() {
		return netip.Addr{}
	}
	return a
}

func parseOptions(b []byte) map[byte][]byte {
	opts := map[byte][]byte{}
	for i := 0; i < len(b); {
		code := b[i]
		if code == 255 {
			break
		}
		if code == 0 {
			i++
			continue
		}
		if i+1 >= len(b) {
			break
		}
		l := int(b[i+1])
		if i+2+l > len(b) {
			break
		}
		opts[code] = b[i+2 : i+2+l]
		i += 2 + l
	}
	return opts
}

func optIP(o []byte) netip.Addr {
	if len(o) != 4 {
		return netip.Addr{}
	}
	return netip.AddrFrom4([4]byte(o))
}

func cleanHost(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
			sb.WriteByte(c)
		}
		if sb.Len() >= 63 {
			break
		}
	}
	return strings.Trim(sb.String(), ".")
}

func (s *Server) inPool(ip netip.Addr) bool {
	return s.cfg.PoolStart.IsValid() && !ip.Less(s.cfg.PoolStart) && !s.cfg.PoolEnd.Less(ip)
}

// free reports whether ip may be handed to mac right now.
func (s *Server) free(ip netip.Addr, mac string) bool {
	if !s.cfg.Subnet.Contains(ip) || ip == s.cfg.ServerIP || ip == s.cfg.Router {
		return false
	}
	if until, ok := s.declined[ip]; ok && s.now().Before(until) {
		return false
	}
	for m, d := range s.cfg.Devices {
		if d.IP == ip && m != mac {
			return false
		}
	}
	for m, l := range s.leases {
		if m != mac && l.IP == ip.String() && s.now().Before(l.Expires) {
			return false
		}
	}
	return true
}

func (s *Server) allocate(mac string, hint netip.Addr) (netip.Addr, bool) {
	if d, ok := s.cfg.Devices[mac]; ok && d.IP.IsValid() && s.cfg.Subnet.Contains(d.IP) {
		return d.IP, true
	}
	if l := s.leases[mac]; l != nil {
		if ip, err := netip.ParseAddr(l.IP); err == nil && s.inPool(ip) && s.free(ip, mac) {
			return ip, true
		}
	}
	if hint.IsValid() && s.inPool(hint) && s.free(hint, mac) {
		return hint, true
	}
	if !s.cfg.PoolStart.IsValid() {
		return netip.Addr{}, false
	}
	for ip := s.cfg.PoolStart; !s.cfg.PoolEnd.Less(ip); ip = ip.Next() {
		if s.free(ip, mac) {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

func (s *Server) admitted(mac string) bool {
	d, known := s.cfg.Devices[mac]
	reason := ""
	switch {
	case known && d.Blocked:
		reason = "device is blocked"
	case !known && s.cfg.KnownOnly:
		reason = "unknown device (known-devices-only mode)"
	default:
		return true
	}
	if t := s.warned[mac]; s.now().Sub(t) > time.Minute {
		s.warned[mac] = s.now()
		s.logf("warn", "ignored DHCP request from %s: %s", mac, reason)
	}
	s.stats.Ignored++
	return false
}

// Handle processes one DHCP message and returns the reply and its
// destination address, or nil when no reply is due.
func (s *Server) Handle(req []byte) ([]byte, netip.Addr) {
	if len(req) < 240 || req[0] != 1 || req[1] != 1 || req[2] != 6 || string(req[236:240]) != string(magic) {
		return nil, netip.Addr{}
	}
	opts := parseOptions(req[240:])
	mt := opts[optMsgType]
	if len(mt) != 1 {
		return nil, netip.Addr{}
	}
	mac := net.HardwareAddr(req[28:34]).String()
	ciaddr := netip.AddrFrom4([4]byte(req[12:16]))
	reqIP := optIP(opts[optReqIP])
	host := cleanHost(opts[optHostname])

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.cfg.ServerIP.IsValid() {
		return nil, netip.Addr{}
	}
	now := s.now()

	switch mt[0] {
	case msgDiscover:
		s.stats.Discover++
		if !s.admitted(mac) {
			return nil, netip.Addr{}
		}
		ip, ok := s.allocate(mac, reqIP)
		if !ok {
			s.logf("warn", "DHCP pool exhausted, no address for %s", mac)
			return nil, netip.Addr{}
		}
		if l := s.leases[mac]; l == nil || l.State != "active" || l.IP != ip.String() {
			s.leases[mac] = &Lease{MAC: mac, IP: ip.String(), Hostname: host, State: "offered", Start: now, Expires: now.Add(time.Minute)}
		}
		s.stats.Offer++
		return s.reply(req, msgOffer, ip), s.dest(req, msgOffer)

	case msgRequest:
		s.stats.Request++
		if sid := optIP(opts[optServerID]); sid.IsValid() && sid != s.cfg.ServerIP {
			if l := s.leases[mac]; l != nil && l.State == "offered" {
				delete(s.leases, mac)
			}
			return nil, netip.Addr{}
		}
		if !s.admitted(mac) {
			return nil, netip.Addr{}
		}
		want := reqIP
		if !want.IsValid() {
			want = ciaddr
		}
		if !want.IsValid() || want.IsUnspecified() {
			return nil, netip.Addr{}
		}
		ip, ok := s.allocate(mac, want)
		if !ok || ip != want {
			s.stats.Nak++
			s.logf("info", "DHCP NAK to %s for %s", mac, want)
			return s.reply(req, msgNak, netip.Addr{}), s.dest(req, msgNak)
		}
		old := s.leases[mac]
		d, isDev := s.cfg.Devices[mac]
		l := &Lease{MAC: mac, IP: ip.String(), Hostname: host, State: "active", Start: now,
			Expires: now.Add(s.cfg.Lease), Static: isDev && d.IP == ip}
		if old != nil {
			if host == "" {
				l.Hostname = old.Hostname
			}
			if old.State == "active" && old.IP == l.IP {
				l.Start = old.Start
			}
		}
		if old == nil || old.State != "active" || old.IP != l.IP {
			name := l.Hostname
			if name == "" {
				name = "unnamed"
			}
			s.logf("ok", "leased %s to %s (%s)", ip, mac, name)
		}
		s.leases[mac] = l
		s.save()
		s.stats.Ack++
		return s.reply(req, msgAck, ip), s.dest(req, msgAck)

	case msgRelease:
		if l := s.leases[mac]; l != nil && l.IP == ciaddr.String() {
			delete(s.leases, mac)
			s.save()
			s.logf("info", "%s released %s", mac, ciaddr)
		}

	case msgDecline:
		if reqIP.IsValid() {
			s.declined[reqIP] = now.Add(10 * time.Minute)
			delete(s.leases, mac)
			s.save()
			s.logf("warn", "%s declined %s (address already in use on the segment)", mac, reqIP)
		}

	case msgInform:
		if s.admitted(mac) && !ciaddr.IsUnspecified() {
			return s.reply(req, msgAck, netip.Addr{}), ciaddr
		}
	}
	return nil, netip.Addr{}
}

func (s *Server) dest(req []byte, mt byte) netip.Addr {
	if g := s.giaddr(req); g.IsValid() {
		return g
	}
	ci := netip.AddrFrom4([4]byte(req[12:16]))
	if mt != msgNak && !ci.IsUnspecified() {
		return ci
	}
	return netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

func (s *Server) reply(req []byte, mt byte, yi netip.Addr) []byte {
	p := make([]byte, 240, 576)
	p[0], p[1], p[2] = 2, 1, 6
	copy(p[4:8], req[4:8])     // xid
	copy(p[10:12], req[10:12]) // flags
	if mt == msgAck {
		copy(p[12:16], req[12:16]) // ciaddr
	}
	if yi.IsValid() {
		copy(p[16:20], yi.AsSlice())
	}
	copy(p[24:28], req[24:28]) // giaddr
	copy(p[28:44], req[28:44]) // chaddr
	copy(p[236:240], magic)
	add := func(code byte, v []byte) { p = append(append(p, code, byte(len(v))), v...) }
	u32 := func(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

	add(optMsgType, []byte{mt})
	add(optServerID, s.cfg.ServerIP.AsSlice())
	if mt != msgNak {
		if yi.IsValid() {
			secs := uint32(s.cfg.Lease / time.Second)
			add(optLease, u32(secs))
			add(optRenew, u32(secs/2))
			add(optRebind, u32(secs/8*7))
		}
		mask := net.CIDRMask(s.cfg.Subnet.Bits(), 32)
		add(optMask, mask)
		bc := s.cfg.Subnet.Masked().Addr().As4()
		for i := range bc {
			bc[i] |= ^mask[i]
		}
		add(optBroadcast, bc[:])
		if s.cfg.Router.IsValid() {
			add(optRouter, s.cfg.Router.AsSlice())
		}
		if len(s.cfg.DNS) > 0 {
			var v []byte
			for _, a := range s.cfg.DNS {
				v = append(v, a.AsSlice()...)
			}
			add(optDNS, v)
		}
		if s.cfg.Domain != "" {
			add(optDomain, []byte(s.cfg.Domain))
		}
	}
	p = append(p, 255)
	for len(p) < 300 {
		p = append(p, 0)
	}
	return p
}

// Leases returns unexpired leases sorted by address.
func (s *Server) Leases() []Lease {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Lease{}
	for mac, l := range s.leases {
		if s.now().After(l.Expires) {
			if l.State == "offered" || s.now().Sub(l.Expires) > 24*time.Hour {
				delete(s.leases, mac)
			}
			continue
		}
		out = append(out, *l)
	}
	sort.Slice(out, func(i, j int) bool {
		a, _ := netip.ParseAddr(out[i].IP)
		b, _ := netip.ParseAddr(out[j].IP)
		return a.Less(b)
	})
	return out
}

func (s *Server) DeleteLease(mac string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.leases, mac)
	s.save()
}

// MACFor returns the MAC holding an active lease on ip.
func (s *Server) MACFor(ip netip.Addr) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	want := ip.String()
	for mac, l := range s.leases {
		if l.IP == want && l.State == "active" && s.now().Before(l.Expires) {
			return mac, true
		}
	}
	return "", false
}

func (s *Server) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}
