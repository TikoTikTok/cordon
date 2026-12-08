package traffic

import (
	"encoding/binary"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRecorder(t *testing.T) {
	sub, host := netip.MustParsePrefix("10.77.0.0/24"), netip.MustParseAddr("10.77.0.1")
	r := New(sub, host)
	c, web := netip.MustParseAddr("10.77.0.100"), netip.MustParseAddr("203.0.113.10")
	r.Name(web, "cdn.example.com")

	pcap := filepath.Join(t.TempDir(), "t.pcap")
	if err := r.CaptureStart(pcap); err != nil {
		t.Fatal(err)
	}
	r.Observe(BuildPacket(6, c, web, 50000, 443, 0x02, 0), true)                                                // SYN up, 40 bytes
	r.Observe(BuildPacket(6, web, c, 443, 50000, 0x18, 1000), true)                                             // data down, 1040
	r.Observe(BuildPacket(17, c, host, 50001, 53, 0, 30), true)                                                 // DNS to host, 58
	r.Observe(BuildPacket(6, c, netip.MustParseAddr("192.168.1.9"), 50002, 445, 0x02, 0), false)                // dropped
	r.Observe(BuildPacket(6, netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("1.1.1.1"), 1, 2, 0, 0), true) // foreign: ignored
	r.Observe([]byte{0x60, 0, 0}, true)                                                                         // not IPv4: ignored
	r.Tick(time.Now())

	s := r.Snapshot()
	if len(s.Series) != 1 || s.Series[0].Up != 98 || s.Series[0].Down != 1040 || s.Series[0].Drop != 1 || s.Series[0].Pkts != 4 {
		t.Fatalf("sample wrong: %+v", s.Series)
	}
	if len(s.Clients) != 1 || s.Clients[0].IP != "10.77.0.100" || s.Clients[0].Down != 1040 || s.Clients[0].Dropped != 1 || s.Clients[0].RateDown != 1040 {
		t.Fatalf("client wrong: %+v", s.Clients)
	}
	if s.FlowCount != 3 || s.Flows[0].Service != "https" || s.Flows[0].Name != "cdn.example.com" || s.Flows[0].Down != 1040 || s.Flows[0].Up != 40 {
		t.Fatalf("flows wrong: %+v", s.Flows)
	}
	if s.Remotes[0].Key != "203.0.113.10" || s.Services[0].Key != "https" || s.Protos[0].Key != "tcp" {
		t.Fatalf("breakdowns wrong: %+v %+v %+v", s.Remotes, s.Services, s.Protos)
	}
	if len(s.Packets) != 4 || s.Packets[0].Flags != "S" || s.Packets[3].Allowed {
		t.Fatalf("packets wrong: %+v", s.Packets)
	}

	if _, err := r.CaptureStop(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(pcap)
	if len(b) != 24+4*16+40+1040+58+40 || binary.LittleEndian.Uint32(b[0:4]) != 0xa1b2c3d4 || binary.LittleEndian.Uint32(b[20:24]) != 101 {
		t.Fatalf("pcap wrong: %d bytes", len(b))
	}
	if binary.LittleEndian.Uint32(b[24+8:24+12]) != 40 {
		t.Fatal("first pcap record length wrong")
	}

	// Idle flows expire.
	r.Tick(time.Now().Add(5 * time.Minute))
	if r.Snapshot().FlowCount != 0 {
		t.Fatal("idle flows should expire")
	}
}

func TestSimulate(t *testing.T) {
	r := New(netip.MustParsePrefix("10.77.0.0/24"), netip.MustParseAddr("10.77.0.1"))
	stop := make(chan struct{})
	go Simulate(r, func() []netip.Addr { return nil }, stop)
	time.Sleep(1500 * time.Millisecond)
	close(stop)
	r.Tick(time.Now())
	if s := r.Snapshot(); s.Series[0].Pkts == 0 || len(s.Clients) == 0 {
		t.Fatalf("simulation produced nothing: %+v", s.Series)
	}
}

func TestLearnDNS(t *testing.T) {
	r := New(netip.MustParsePrefix("192.168.0.0/24"), netip.Addr{})
	dns := []byte{0, 1, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1,
		0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 9, 0, 2, 0xC0, 0x0C, // CNAME
		0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 93, 184, 216, 34}
	udp := []byte{0, 53, 0xC0, 0x00, 0, byte(8 + len(dns)), 0, 0}
	ip := []byte{0x45, 0, 0, byte(20 + len(udp) + len(dns)), 0, 0, 0, 0, 64, 17, 0, 0, 8, 8, 8, 8, 192, 168, 0, 3}
	pkt := append(append(ip, udp...), dns...)
	r.LearnDNS(pkt)
	if r.names[netip.MustParseAddr("93.184.216.34")] != "example.com" {
		t.Fatalf("name not learned: %v", r.names)
	}
	for i := range pkt {
		r.LearnDNS(pkt[:i]) // truncated input must not panic
	}
}

func TestPacketFilterAndInspectorStore(t *testing.T) {
	// The search's time budget is wall-clock; on a busy test machine it could
	// end before the matches, which is not what this test is about.
	defer func(b time.Duration) { searchBudget = b }(searchBudget)
	searchBudget = time.Minute
	r := New(netip.MustParsePrefix("10.77.0.0/24"), netip.MustParseAddr("10.77.0.1"))
	rng := rand.New(rand.NewSource(1))
	c := netip.MustParseAddr("10.77.0.100")
	showcase(r, c, rng)
	for i := 0; i < 3000; i++ { // noise after the interesting part
		r.Observe(BuildPacket(6, c, netip.MustParseAddr("203.0.113.10"), 50000, 443, 0x18, 1200), true)
	}
	s := r.Snapshot("http json")
	if len(s.Packets) == 0 || s.Searched == 0 {
		t.Fatalf("filter found nothing (searched %d)", s.Searched)
	}
	for _, p := range s.Packets {
		if p.App != "HTTP" || !strings.Contains(strings.ToLower(p.Info), "json") {
			t.Errorf("unexpected match: %+v", p)
		}
	}
	if s := r.Snapshot("client hello cdn.example.com"); len(s.Packets) != 1 || s.Packets[0].App != "TLS" {
		t.Errorf("TLS hello not found: %+v", s.Packets)
	}
	if s := r.Snapshot("dns api.example.org"); len(s.Packets) != 2 {
		t.Errorf("want query and answer, got %d", len(s.Packets))
	}
	conv, _ := r.Conversation(s.Packets[0].ID)
	if len(conv) < 10 {
		t.Errorf("conversation too short: %d packets", len(conv))
	}
	if _, ok := r.Raw(s.Packets[0].ID); !ok {
		t.Error("raw packet missing")
	}
}

// The judge decides every verdict, whatever the source claims (dry-run runs the rule engine this way).
func TestJudge(t *testing.T) {
	sub, host := netip.MustParsePrefix("10.77.0.0/24"), netip.MustParseAddr("10.77.0.1")
	r := New(sub, host)
	c := netip.MustParseAddr("10.77.0.100")
	r.SetJudge(func(raw []byte) bool { return raw[9] != 6 || raw[23] != 0x5c }) // drop TCP to port 4444 (0x115c)
	r.Observe(BuildPacket(6, c, netip.MustParseAddr("203.0.113.200"), 50000, 4444, 0x02, 0), true)
	r.Observe(BuildPacket(6, c, netip.MustParseAddr("203.0.113.10"), 50001, 443, 0x02, 0), false)
	r.Tick(time.Now())
	s := r.Snapshot()
	if len(s.Series) != 1 || s.Series[0].Drop != 1 || s.Series[0].Pkts != 2 {
		t.Fatalf("judge not applied: %+v", s.Series)
	}
}
