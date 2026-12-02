// Package fw is the packet firewall: an ordered, stateful rule engine
// (filter.go) fed by WinDivert packet interception (engine.go).
package fw

import (
	"encoding/binary"
	"net/netip"
	"sort"
	"sync"
	"time"

	"cordon/internal/model"
)

type Chain uint8

const (
	Input   Chain = iota // segment -> this host
	Forward              // segment <-> beyond this host
	Output               // this host -> segment
)

func (c Chain) String() string { return [...]string{"input", "forward", "output"}[c] }

const (
	protoICMP = 1
	protoTCP  = 6
	protoUDP  = 17
)

type Packet struct {
	Proto        uint8
	Src, Dst     netip.Addr
	SPort, DPort uint16
	Len          int
}

// Parse decodes an IPv4 header and the transport ports.
func Parse(b []byte) (Packet, bool) {
	if len(b) < 20 || b[0]>>4 != 4 {
		return Packet{}, false
	}
	ihl := int(b[0]&0x0F) * 4
	if ihl < 20 || len(b) < ihl {
		return Packet{}, false
	}
	p := Packet{Proto: b[9], Src: netip.AddrFrom4([4]byte(b[12:16])), Dst: netip.AddrFrom4([4]byte(b[16:20])), Len: len(b)}
	fragOffset := binary.BigEndian.Uint16(b[6:8]) & 0x1FFF
	if fragOffset == 0 && (p.Proto == protoTCP || p.Proto == protoUDP) && len(b) >= ihl+4 {
		p.SPort = binary.BigEndian.Uint16(b[ihl : ihl+2])
		p.DPort = binary.BigEndian.Uint16(b[ihl+2 : ihl+4])
	}
	return p, true
}

type rule struct {
	id    string
	name  string
	chain Chain
	allow bool
	proto string
	src   model.AddrSpec
	dst   model.AddrSpec
	ports []model.PortRange
	log   bool
}

func (r *rule) match(p Packet) bool {
	switch r.proto {
	case "tcp":
		if p.Proto != protoTCP {
			return false
		}
	case "udp":
		if p.Proto != protoUDP {
			return false
		}
	case "tcp+udp":
		if p.Proto != protoTCP && p.Proto != protoUDP {
			return false
		}
	case "icmp":
		if p.Proto != protoICMP {
			return false
		}
	}
	if !r.src.Contains(p.Src) || !r.dst.Contains(p.Dst) {
		return false
	}
	if len(r.ports) > 0 {
		if p.Proto != protoTCP && p.Proto != protoUDP {
			return false
		}
		hit := false
		for _, pr := range r.ports {
			if p.DPort >= pr.Lo && p.DPort <= pr.Hi {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

// Policy is a compiled rule set for one network.
type Policy struct {
	HostIP   netip.Addr
	Subnet   netip.Prefix
	defaults [3]bool
	rules    []rule
	strict   bool
	// Blocked reports whether an address belongs to a blocked device.
	Blocked func(netip.Addr) bool
	// Known reports whether an address has a lease or reservation.
	Known func(netip.Addr) bool
}

// Compile turns a validated network into a policy.
func Compile(n *model.Network) *Policy {
	f := n.Firewall
	p := &Policy{HostIP: n.HostAddr(), Subnet: n.Subnet(), strict: f.StrictLeases,
		defaults: [3]bool{f.DefaultInput == "allow", f.DefaultForward == "allow", f.DefaultOutput == "allow"}}
	chains := map[string]Chain{"input": Input, "forward": Forward, "output": Output}
	for _, r := range f.Rules {
		if !r.Enabled {
			continue
		}
		src, err1 := n.ParseAddr(r.Src)
		dst, err2 := n.ParseAddr(r.Dst)
		ports, err3 := model.ParsePorts(r.Ports)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		p.rules = append(p.rules, rule{id: r.ID, name: r.Name, chain: chains[r.Chain], allow: r.Action == "allow",
			proto: r.Proto, src: src, dst: dst, ports: ports, log: r.Log})
	}
	return p
}

type Verdict struct {
	Allow  bool
	Rule   string // rule name, when a rule decided
	RuleID string
	Reason string // state | rule | default | blocked | strict
	Log    bool
}

type flowKey struct {
	proto  uint8
	a, b   netip.Addr
	ap, bp uint16
}

type Counter struct {
	Pkts  uint64 `json:"pkts"`
	Bytes uint64 `json:"bytes"`
}

type ChainStats struct {
	Allowed uint64 `json:"allowed"`
	Dropped uint64 `json:"dropped"`
}

type Client struct {
	IP       string    `json:"ip"`
	LastSeen time.Time `json:"lastSeen"`
	Pkts     uint64    `json:"pkts"`
	Bytes    uint64    `json:"bytes"`
	Dropped  uint64    `json:"dropped"`
}

type Event struct {
	Time   time.Time `json:"t"`
	Chain  string    `json:"chain"`
	Action string    `json:"action"`
	Proto  string    `json:"proto"`
	Src    string    `json:"src"`
	Dst    string    `json:"dst"`
	DPort  uint16    `json:"dport"`
	Reason string    `json:"reason"`
	Count  int       `json:"count"`
}

type Snapshot struct {
	Chains  map[string]ChainStats `json:"chains"`
	Rules   map[string]Counter    `json:"rules"`
	States  int                   `json:"states"`
	Clients []Client              `json:"clients"`
	Log     []Event               `json:"log"`
}

// Filter evaluates packets against a policy and tracks connection state.
type Filter struct {
	mu      sync.Mutex
	pol     *Policy
	flows   map[flowKey]time.Time // value = expiry
	chains  [3]ChainStats
	rules   map[string]*Counter
	clients map[netip.Addr]*Client
	log     []Event
	lastLog map[flowKey]int // index into log for de-duplication
	sweep   time.Time
}

const maxFlows = 1 << 16

func NewFilter(p *Policy) *Filter {
	return &Filter{pol: p, flows: map[flowKey]time.Time{}, rules: map[string]*Counter{},
		clients: map[netip.Addr]*Client{}, lastLog: map[flowKey]int{}}
}

// SetPolicy swaps the rule set. Connection state is flushed so that removed
// permissions take effect immediately.
func (f *Filter) SetPolicy(p *Policy) {
	f.mu.Lock()
	f.pol = p
	f.flows = map[flowKey]time.Time{}
	f.mu.Unlock()
}

func ttl(proto uint8) time.Duration {
	switch proto {
	case protoTCP:
		return 5 * time.Minute
	case protoUDP:
		return time.Minute
	}
	return 30 * time.Second
}

func protoName(p uint8) string {
	switch p {
	case protoTCP:
		return "tcp"
	case protoUDP:
		return "udp"
	case protoICMP:
		return "icmp"
	}
	return "ip/" + itoa(int(p))
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func (f *Filter) decide(chain Chain, p Packet, now time.Time) Verdict {
	pol := f.pol
	if pol.Blocked != nil && (pol.Blocked(p.Src) || pol.Blocked(p.Dst)) {
		return Verdict{Reason: "blocked device", Log: true}
	}
	fwd := flowKey{p.Proto, p.Src, p.Dst, p.SPort, p.DPort}
	rev := flowKey{p.Proto, p.Dst, p.Src, p.DPort, p.SPort}
	for _, k := range [2]flowKey{fwd, rev} {
		if exp, ok := f.flows[k]; ok {
			if now.Before(exp) {
				f.flows[k] = now.Add(ttl(p.Proto))
				return Verdict{Allow: true, Reason: "state"}
			}
			delete(f.flows, k)
		}
	}
	if pol.strict && pol.Known != nil && chain != Output && pol.Subnet.Contains(p.Src) && p.Src != pol.HostIP && !pol.Known(p.Src) {
		return Verdict{Reason: "no lease (strict)", Log: true}
	}
	v := Verdict{Allow: pol.defaults[chain], Reason: "default"}
	for i := range pol.rules {
		r := &pol.rules[i]
		if r.chain == chain && r.match(p) {
			v = Verdict{Allow: r.allow, Rule: r.name, RuleID: r.id, Reason: "rule", Log: r.log}
			break
		}
	}
	if v.Allow && len(f.flows) < maxFlows {
		f.flows[fwd] = now.Add(ttl(p.Proto))
	}
	return v
}

// Decide returns the verdict for a packet and records statistics.
func (f *Filter) Decide(chain Chain, p Packet, now time.Time) Verdict {
	f.mu.Lock()
	defer f.mu.Unlock()
	v := f.decide(chain, p, now)

	if v.Allow {
		f.chains[chain].Allowed++
	} else {
		f.chains[chain].Dropped++
	}
	if v.RuleID != "" {
		c := f.rules[v.RuleID]
		if c == nil {
			c = &Counter{}
			f.rules[v.RuleID] = c
		}
		c.Pkts++
		c.Bytes += uint64(p.Len)
	}
	if f.pol.Subnet.Contains(p.Src) && p.Src != f.pol.HostIP {
		c := f.clients[p.Src]
		if c == nil && len(f.clients) < 4096 {
			c = &Client{IP: p.Src.String()}
			f.clients[p.Src] = c
		}
		if c != nil {
			c.LastSeen = now
			c.Pkts++
			c.Bytes += uint64(p.Len)
			if !v.Allow {
				c.Dropped++
			}
		}
	}
	if v.Log || (!v.Allow && v.Reason != "state") {
		f.record(chain, p, v, now)
	}
	if now.Sub(f.sweep) > 30*time.Second {
		f.sweep = now
		for k, exp := range f.flows {
			if now.After(exp) {
				delete(f.flows, k)
			}
		}
	}
	return v
}

func (f *Filter) record(chain Chain, p Packet, v Verdict, now time.Time) {
	// Collapse repeats of the same flow signature within ten seconds.
	k := flowKey{p.Proto, p.Src, p.Dst, uint16(chain), p.DPort}
	if i, ok := f.lastLog[k]; ok && i < len(f.log) && now.Sub(f.log[i].Time) < 10*time.Second &&
		f.log[i].Src == p.Src.String() && f.log[i].DPort == p.DPort {
		f.log[i].Count++
		return
	}
	action, reason := "drop", v.Reason
	if v.Allow {
		action = "allow"
	}
	if v.Rule != "" {
		reason = v.Rule
	}
	f.log = append(f.log, Event{Time: now, Chain: chain.String(), Action: action, Proto: protoName(p.Proto),
		Src: p.Src.String(), Dst: p.Dst.String(), DPort: p.DPort, Reason: reason, Count: 1})
	if len(f.log) > 400 {
		f.log = append([]Event{}, f.log[len(f.log)-300:]...)
		f.lastLog = map[flowKey]int{}
	}
	f.lastLog[k] = len(f.log) - 1
}

func (f *Filter) Snapshot() Snapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := Snapshot{Chains: map[string]ChainStats{}, Rules: map[string]Counter{}, States: len(f.flows),
		Clients: []Client{}, Log: append([]Event{}, f.log...)}
	for i, c := range f.chains {
		s.Chains[Chain(i).String()] = c
	}
	for id, c := range f.rules {
		s.Rules[id] = *c
	}
	for _, c := range f.clients {
		s.Clients = append(s.Clients, *c)
	}
	sort.Slice(s.Clients, func(i, j int) bool { return s.Clients[i].LastSeen.After(s.Clients[j].LastSeen) })
	return s
}
