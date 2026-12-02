package fw

import (
	"net/netip"
	"testing"
	"time"

	"cordon/internal/model"
)

func pkt(proto uint8, src, dst string, sport, dport uint16) Packet {
	return Packet{Proto: proto, Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), SPort: sport, DPort: dport, Len: 60}
}

func TestDefaultIsolation(t *testing.T) {
	n := model.NewNetwork()
	if err := n.Validate(); err != nil {
		t.Fatal(err)
	}
	f := NewFilter(Compile(n))
	now := time.Now()

	// Out of the box nothing is forwarded.
	if f.Decide(Forward, pkt(protoTCP, "10.77.0.100", "93.184.216.34", 40000, 443), now).Allow {
		t.Fatal("forwarding must be dropped by default")
	}
	// DNS and ping to the host are allowed, other host ports are not.
	if !f.Decide(Input, pkt(protoUDP, "10.77.0.100", "10.77.0.1", 5000, 53), now).Allow {
		t.Fatal("DNS to host should be allowed")
	}
	if !f.Decide(Input, pkt(protoICMP, "10.77.0.100", "10.77.0.1", 0, 0), now).Allow {
		t.Fatal("ping to host should be allowed")
	}
	if f.Decide(Input, pkt(protoTCP, "10.77.0.100", "10.77.0.1", 5000, 445), now).Allow {
		t.Fatal("SMB to host must be dropped")
	}
	// The host may talk to clients, and the reply comes back through state.
	if !f.Decide(Output, pkt(protoTCP, "10.77.0.1", "10.77.0.100", 50000, 22), now).Allow {
		t.Fatal("output should be allowed")
	}
	v := f.Decide(Input, pkt(protoTCP, "10.77.0.100", "10.77.0.1", 22, 50000), now)
	if !v.Allow || v.Reason != "state" {
		t.Fatalf("reply should pass by state, got %+v", v)
	}
	// State expires.
	if f.Decide(Input, pkt(protoTCP, "10.77.0.100", "10.77.0.1", 22, 50000), now.Add(10*time.Minute)).Allow {
		t.Fatal("expired state must not allow")
	}
}

func TestOrderedRulesAndState(t *testing.T) {
	n := model.NewNetwork()
	n.Firewall.Rules = []model.Rule{
		{Name: "no telemetry", Enabled: true, Chain: "forward", Action: "drop", Proto: "any", Src: "net", Dst: "203.0.113.0/24"},
		{Name: "web", Enabled: true, Chain: "forward", Action: "allow", Proto: "tcp", Src: "net", Dst: "any", Ports: "80,443,8000-8100"},
		{Name: "off", Enabled: false, Chain: "forward", Action: "allow", Proto: "any", Src: "any", Dst: "any"},
	}
	if err := n.Validate(); err != nil {
		t.Fatal(err)
	}
	f := NewFilter(Compile(n))
	now := time.Now()
	if f.Decide(Forward, pkt(protoTCP, "10.77.0.100", "203.0.113.9", 40000, 443), now).Allow {
		t.Fatal("first matching rule (drop) must win")
	}
	if !f.Decide(Forward, pkt(protoTCP, "10.77.0.100", "198.51.100.7", 40000, 8050), now).Allow {
		t.Fatal("port range should match")
	}
	if !f.Decide(Forward, pkt(protoTCP, "198.51.100.7", "10.77.0.100", 8050, 40000), now).Allow {
		t.Fatal("return traffic should pass by state")
	}
	if f.Decide(Forward, pkt(protoTCP, "198.51.100.7", "10.77.0.100", 8050, 40001), now).Allow {
		t.Fatal("unsolicited inbound must be dropped")
	}
	if f.Decide(Forward, pkt(protoUDP, "10.77.0.100", "198.51.100.7", 40000, 443), now).Allow {
		t.Fatal("disabled rule must not apply; UDP is not allowed")
	}
	// Changing policy flushes state.
	n.Firewall.Rules = nil
	f.SetPolicy(Compile(n))
	if f.Decide(Forward, pkt(protoTCP, "198.51.100.7", "10.77.0.100", 8050, 40000), now).Allow {
		t.Fatal("state must be flushed when the policy changes")
	}
	snap := f.Snapshot()
	if snap.Chains["forward"].Dropped == 0 || len(snap.Log) == 0 || len(snap.Clients) != 1 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
}

func TestBlockedAndStrict(t *testing.T) {
	n := model.NewNetwork()
	n.Firewall.StrictLeases = true
	n.Firewall.DefaultInput = "allow"
	_ = n.Validate()
	p := Compile(n)
	blocked := netip.MustParseAddr("10.77.0.66")
	known := netip.MustParseAddr("10.77.0.100")
	p.Blocked = func(a netip.Addr) bool { return a == blocked }
	p.Known = func(a netip.Addr) bool { return a == known || a == blocked }
	f := NewFilter(p)
	now := time.Now()
	if f.Decide(Input, pkt(protoICMP, "10.77.0.66", "10.77.0.1", 0, 0), now).Allow {
		t.Fatal("blocked device must be dropped")
	}
	if f.Decide(Output, pkt(protoICMP, "10.77.0.1", "10.77.0.66", 0, 0), now).Allow {
		t.Fatal("traffic to a blocked device must be dropped")
	}
	if f.Decide(Input, pkt(protoTCP, "10.77.0.200", "10.77.0.1", 1, 80), now).Allow {
		t.Fatal("address without a lease must be dropped in strict mode")
	}
	if !f.Decide(Input, pkt(protoTCP, "10.77.0.100", "10.77.0.1", 1, 80), now).Allow {
		t.Fatal("leased address should pass")
	}
}

func TestParse(t *testing.T) {
	b := []byte{0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0, 10, 77, 0, 100, 1, 1, 1, 1, 0x9c, 0x40, 0x01, 0xbb, 0, 0, 0, 0}
	p, ok := Parse(b)
	if !ok || p.Proto != protoTCP || p.Src.String() != "10.77.0.100" || p.Dst.String() != "1.1.1.1" || p.SPort != 40000 || p.DPort != 443 {
		t.Fatalf("bad parse: %+v", p)
	}
	if _, ok := Parse([]byte{0x60, 0, 0}); ok {
		t.Fatal("IPv6 must not parse as IPv4")
	}
	nf, ff := Filters(netip.MustParsePrefix("10.77.0.0/24"))
	if nf == "" || ff != "ip and ((ip.SrcAddr >= 10.77.0.0 and ip.SrcAddr <= 10.77.0.255) or (ip.DstAddr >= 10.77.0.0 and ip.DstAddr <= 10.77.0.255))" {
		t.Fatalf("unexpected filter: %s", ff)
	}
}
