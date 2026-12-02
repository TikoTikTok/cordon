package dhcp

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func testServer() *Server {
	s := New("", nil)
	s.SetConfig(Config{
		ServerIP: netip.MustParseAddr("10.77.0.1"), Subnet: netip.MustParsePrefix("10.77.0.0/24"),
		PoolStart: netip.MustParseAddr("10.77.0.100"), PoolEnd: netip.MustParseAddr("10.77.0.101"),
		Lease: time.Hour, DNS: []netip.Addr{netip.MustParseAddr("10.77.0.1")}, Domain: "lab",
		Devices: map[string]Device{
			"02:00:00:00:00:aa": {IP: netip.MustParseAddr("10.77.0.50")},
			"02:00:00:00:00:bb": {Blocked: true},
		},
	})
	return s
}

func packet(mt byte, mac string, opts map[byte][]byte) []byte {
	p := make([]byte, 240)
	p[0], p[1], p[2] = 1, 1, 6
	p[4], p[5], p[6], p[7] = 1, 2, 3, 4
	hw, _ := net.ParseMAC(mac)
	copy(p[28:], hw)
	copy(p[236:], magic)
	p = append(p, optMsgType, 1, mt)
	for k, v := range opts {
		p = append(append(p, k, byte(len(v))), v...)
	}
	return append(p, 255)
}

func yiaddr(resp []byte) netip.Addr { return netip.AddrFrom4([4]byte(resp[16:20])) }

func msgType(resp []byte) byte { return parseOptions(resp[240:])[optMsgType][0] }

func TestDiscoverRequestAck(t *testing.T) {
	s := testServer()
	mac := "02:00:00:00:00:01"
	offer, dst := s.Handle(packet(msgDiscover, mac, map[byte][]byte{optHostname: []byte("kali")}))
	if offer == nil || msgType(offer) != msgOffer {
		t.Fatal("expected an offer")
	}
	if dst.String() != "255.255.255.255" {
		t.Fatalf("offer should be broadcast, got %s", dst)
	}
	ip := yiaddr(offer)
	if ip.String() != "10.77.0.100" {
		t.Fatalf("first pool address expected, got %s", ip)
	}
	opts := parseOptions(offer[240:])
	if _, hasRouter := opts[optRouter]; hasRouter {
		t.Fatal("no gateway must be advertised while the uplink is closed")
	}
	if string(opts[optDomain]) != "lab" || len(opts[optDNS]) != 4 {
		t.Fatal("domain / DNS options missing")
	}
	ack, _ := s.Handle(packet(msgRequest, mac, map[byte][]byte{optReqIP: ip.AsSlice(), optServerID: {10, 77, 0, 1}}))
	if ack == nil || msgType(ack) != msgAck || yiaddr(ack) != ip {
		t.Fatal("expected an ACK for the offered address")
	}
	ls := s.Leases()
	if len(ls) != 1 || ls[0].State != "active" || ls[0].Hostname != "kali" {
		t.Fatalf("unexpected leases: %+v", ls)
	}
	if got, ok := s.MACFor(ip); !ok || got != mac {
		t.Fatal("MACFor should find the lease")
	}
}

func TestReservationBlockAndKnownOnly(t *testing.T) {
	s := testServer()
	offer, _ := s.Handle(packet(msgDiscover, "02:00:00:00:00:aa", nil))
	if offer == nil || yiaddr(offer).String() != "10.77.0.50" {
		t.Fatal("reserved address expected")
	}
	if r, _ := s.Handle(packet(msgDiscover, "02:00:00:00:00:bb", nil)); r != nil {
		t.Fatal("blocked device must be ignored")
	}
	s.cfg.KnownOnly = true
	if r, _ := s.Handle(packet(msgDiscover, "02:00:00:00:00:02", nil)); r != nil {
		t.Fatal("unknown device must be ignored in known-only mode")
	}
}

func TestNakAndExhaustion(t *testing.T) {
	s := testServer()
	// Asking for an address outside the subnet is refused.
	nak, dst := s.Handle(packet(msgRequest, "02:00:00:00:00:03", map[byte][]byte{optReqIP: {192, 168, 1, 5}}))
	if nak == nil || msgType(nak) != msgNak || dst.String() != "255.255.255.255" {
		t.Fatal("expected a broadcast NAK")
	}
	for i, mac := range []string{"02:00:00:00:00:04", "02:00:00:00:00:05"} {
		o, _ := s.Handle(packet(msgDiscover, mac, nil))
		if o == nil {
			t.Fatalf("client %d should get an offer", i)
		}
		s.Handle(packet(msgRequest, mac, map[byte][]byte{optReqIP: yiaddr(o).AsSlice()}))
	}
	if o, _ := s.Handle(packet(msgDiscover, "02:00:00:00:00:06", nil)); o != nil {
		t.Fatal("pool of two should be exhausted")
	}
	// A request for somebody else's address is refused.
	nak, _ = s.Handle(packet(msgRequest, "02:00:00:00:00:06", map[byte][]byte{optReqIP: {10, 77, 0, 100}}))
	if nak == nil || msgType(nak) != msgNak {
		t.Fatal("expected NAK for an address in use")
	}
}

func TestOverSocket(t *testing.T) {
	s := testServer()
	s.ReplyToSender = true
	if err := s.Start(netip.MustParseAddr("127.0.0.1"), 46767); err != nil {
		t.Skip("cannot bind test port:", err)
	}
	defer s.Stop()
	c, err := net.Dial("udp4", "127.0.0.1:46767")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write(packet(msgDiscover, "02:00:00:00:00:09", nil))
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil || msgType(buf[:n]) != msgOffer {
		t.Fatalf("no offer over the socket: %v", err)
	}
}
