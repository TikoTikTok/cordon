package dns

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"testing"
)

func query(name string, qtype uint16) []byte {
	m := []byte{0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(name, ".") {
		m = append(append(m, byte(len(l))), l...)
	}
	m = append(m, 0)
	m = binary.BigEndian.AppendUint16(m, qtype)
	return binary.BigEndian.AppendUint16(m, 1)
}

func rcode(r []byte) int   { return int(r[3] & 0x0F) }
func answers(r []byte) int { return int(binary.BigEndian.Uint16(r[6:8])) }
func lastIP(r []byte) string {
	return netip.AddrFrom4([4]byte(r[len(r)-4:])).String()
}

func TestIsolatedResolver(t *testing.T) {
	s := New()
	s.SetConfig(Config{Blocklist: []string{"ads.example"}, Resolve: func(n string) (netip.Addr, bool) {
		if n == "kali.lab" {
			return netip.MustParseAddr("10.77.0.100"), true
		}
		return netip.Addr{}, false
	}})
	r := s.Handle(query("Kali.LAB", 1), "c", false)
	if rcode(r) != 0 || answers(r) != 1 || lastIP(r) != "10.77.0.100" || r[0] != 0xAB || r[2]&0x80 == 0 {
		t.Fatalf("local A record wrong: % x", r)
	}
	if r := s.Handle(query("kali.lab", 28), "c", false); rcode(r) != 0 || answers(r) != 0 {
		t.Fatal("AAAA for a local name should be an empty NOERROR")
	}
	if r := s.Handle(query("example.com", 1), "c", false); rcode(r) != 3 {
		t.Fatal("outside names must not resolve while isolated")
	}
	if r := s.Handle(query("x.ads.example", 1), "c", false); rcode(r) != 3 {
		t.Fatal("blocklisted name must be NXDOMAIN")
	}
	st, recent := s.Stats()
	if st.Queries != 4 || st.Local != 2 || st.Refused != 1 || st.Blocked != 1 || len(recent) != 4 {
		t.Fatalf("stats wrong: %+v", st)
	}
	if s.Handle([]byte{1, 2, 3}, "c", false) != nil {
		t.Fatal("garbage must be ignored")
	}
}

func TestSinkholeAndForward(t *testing.T) {
	s := New()
	s.SetConfig(Config{Sinkhole: netip.MustParseAddr("10.77.0.1")})
	if r := s.Handle(query("c2.evil.test", 1), "c", false); answers(r) != 1 || lastIP(r) != "10.77.0.1" {
		t.Fatal("sinkhole should answer every unknown name")
	}

	// Fake upstream that answers 9.9.9.9 to everything.
	up, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skip(err)
	}
	defer up.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := up.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _, end, _ := parseQuestion(buf[:n])
			_, _ = up.WriteToUDP(answer(buf[:n], end, 0, netip.MustParseAddr("9.9.9.9")), from)
		}
	}()
	s.SetConfig(Config{Forward: true, Upstreams: []string{up.LocalAddr().String()}, Blocklist: []string{"blocked.test"}})
	if r := s.Handle(query("example.com", 1), "c", false); answers(r) != 1 || lastIP(r) != "9.9.9.9" {
		t.Fatal("forwarded answer expected")
	}
	if r := s.Handle(query("blocked.test", 1), "c", false); rcode(r) != 3 {
		t.Fatal("blocklist must win over forwarding")
	}
}

func TestAnswersA(t *testing.T) {
	q := query("example.com", 1)
	_, _, end, _ := parseQuestion(q)
	r := answer(q, end, 0, netip.MustParseAddr("9.9.9.9"), netip.MustParseAddr("1.2.3.4"))
	got := answersA(r)
	if len(got) != 2 || got[0].String() != "9.9.9.9" || got[1].String() != "1.2.3.4" {
		t.Fatalf("answersA: %v", got)
	}
	if answersA([]byte{1, 2, 3}) != nil || len(answersA(r[:len(r)-3])) != 1 {
		t.Fatal("truncated messages must be handled")
	}
}
