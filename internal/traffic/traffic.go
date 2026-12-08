// Package traffic turns observed packets into live statistics: throughput
// over time, per-client and per-destination totals, connections, a packet
// stream and optional pcap recording.
package traffic

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cordon/internal/dissect"
)

const (
	seriesLen   = 300 // seconds of history
	maxFlows    = 8000
	maxRemotes  = 4000
	packetRing  = 400
	pcapMaxSize = 512 << 20
	rawMaxBytes = 64 << 20 // raw packets kept for inspection
	rawMaxPkts  = 200000
)

type Sample struct {
	T    int64  `json:"t"` // unix seconds
	Up   uint64 `json:"up"`
	Down uint64 `json:"down"`
	Pkts uint64 `json:"pkts"`
	Drop uint64 `json:"drop"`
}

type Counter struct {
	Bytes uint64 `json:"bytes"`
	Pkts  uint64 `json:"pkts"`
}

type flowKey struct {
	proto          uint8
	client, remote netip.Addr
	cport, rport   uint16
}

type flow struct {
	key              flowKey
	first, last      time.Time
	up, down         Counter
	dropped          uint64
	prevUp, prevDown uint64
	rateUp, rateDown uint64
	flags            uint8 // union of TCP flags seen
}

type client struct {
	up, down         Counter
	dropped          uint64
	prevUp, prevDown uint64
	rateUp, rateDown uint64
	last             time.Time
	flows            int
}

type remoteStat struct {
	Counter
	last time.Time
}

type Packet struct {
	T       int64  `json:"t"` // unix milliseconds
	Dir     string `json:"dir"`
	Proto   string `json:"proto"`
	Src     string `json:"src"`
	Dst     string `json:"dst"`
	SPort   uint16 `json:"sport"`
	DPort   uint16 `json:"dport"`
	Len     int    `json:"len"`
	Flags   string `json:"flags"`
	Allowed bool   `json:"allowed"`
	ID      uint64 `json:"id"`
	App     string `json:"app"`  // highest protocol recognised
	Info    string `json:"info"` // one-line summary
}

// rawPkt is a captured packet kept for the inspector.
type rawPkt struct {
	id      uint64
	t       time.Time
	data    []byte
	allowed bool
	up      bool
	key     flowKey
	meta    atomic.Pointer[pktMeta]
}

// pktMeta is the decoded summary of a packet, computed on first use.
type pktMeta struct {
	app, info, hay string
}

func (p *rawPkt) describe() *pktMeta {
	if m := p.meta.Load(); m != nil {
		return m
	}
	d := dissect.Dissect(p.data)
	m := &pktMeta{app: d.Proto, info: d.Info}
	v := p.view()
	m.hay = strings.ToLower(fmt.Sprintf("%s %s %s:%d %s:%d %s %s", d.Proto, v.Proto, v.Src, v.SPort, v.Dst, v.DPort, d.Info, map[bool]string{true: "", false: "dropped"}[p.allowed]))
	p.meta.Store(m)
	return m
}

// view builds the packet-list entry of a stored packet.
func (p *rawPkt) view() Packet {
	v := Packet{T: p.t.UnixMilli(), Dir: map[bool]string{true: "up", false: "down"}[p.up], Len: len(p.data), Allowed: p.allowed, ID: p.id}
	b := p.data
	if len(b) >= 20 {
		v.Proto = protoName(b[9])
		v.Src, v.Dst = netip.AddrFrom4([4]byte(b[12:16])).String(), netip.AddrFrom4([4]byte(b[16:20])).String()
		v.Len = max(int(binary.BigEndian.Uint16(b[2:4])), len(b))
		ihl := int(b[0]&0x0F) * 4
		if (b[9] == 6 || b[9] == 17) && len(b) >= ihl+4 {
			v.SPort, v.DPort = binary.BigEndian.Uint16(b[ihl:]), binary.BigEndian.Uint16(b[ihl+2:])
			if b[9] == 6 && len(b) >= ihl+14 {
				v.Flags = flagString(b[ihl+13] & 0x3F)
			}
		}
	}
	if m := p.meta.Load(); m != nil {
		v.App, v.Info = m.app, m.info
	}
	return v
}

// Recorder aggregates packets for one network.
type Recorder struct {
	judge  atomic.Pointer[func(raw []byte) bool]
	mu     sync.Mutex
	subnet netip.Prefix
	host   netip.Addr

	cur      Sample
	series   []Sample
	total    Sample
	flows    map[flowKey]*flow
	clients  map[netip.Addr]*client
	protos   map[string]*Counter
	services map[string]*Counter
	remotes  map[netip.Addr]*remoteStat
	names    map[netip.Addr]string
	packets  []Packet
	raws     []*rawPkt
	rawBytes int
	nextID   uint64

	source string
	note   string

	pcapFile  *os.File
	pcapBuf   *bufio.Writer
	pcapPath  string
	pcapPkts  uint64
	pcapBytes uint64
	pcapNote  string

	stop chan struct{}
	now  func() time.Time
}

func New(subnet netip.Prefix, host netip.Addr) *Recorder {
	r := &Recorder{subnet: subnet, host: host, flows: map[flowKey]*flow{}, clients: map[netip.Addr]*client{},
		protos: map[string]*Counter{}, services: map[string]*Counter{}, remotes: map[netip.Addr]*remoteStat{},
		names: map[netip.Addr]string{}, stop: make(chan struct{}), now: time.Now, source: "none"}
	r.names[host] = "this PC"
	return r
}

// Start runs the once-a-second bookkeeping until Stop.
func (r *Recorder) Start() {
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-r.stop:
				return
			case now := <-t.C:
				r.Tick(now)
			}
		}
	}()
}

func (r *Recorder) Stop() {
	select {
	case <-r.stop:
	default:
		close(r.stop)
	}
	_, _ = r.CaptureStop()
}

func (r *Recorder) Subnet() netip.Prefix { return r.subnet }

// SetSource records where packets come from, for display.
func (r *Recorder) SetSource(source, note string) {
	r.mu.Lock()
	r.source, r.note = source, note
	r.mu.Unlock()
}

// Name remembers a hostname for an address (learned from DNS answers).
func (r *Recorder) Name(ip netip.Addr, name string) {
	r.mu.Lock()
	if len(r.names) < 20000 {
		r.names[ip] = name
	}
	r.mu.Unlock()
}

var wellKnown = map[uint16]string{20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 67: "dhcp", 68: "dhcp",
	80: "http", 88: "kerberos", 110: "pop3", 123: "ntp", 135: "msrpc", 137: "netbios", 138: "netbios", 139: "netbios", 143: "imap",
	161: "snmp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps", 514: "syslog", 587: "smtp", 636: "ldaps", 853: "dns-tls",
	993: "imaps", 995: "pop3s", 1433: "mssql", 1883: "mqtt", 1900: "ssdp", 3306: "mysql", 3389: "rdp", 4444: "tcp/4444",
	5353: "mdns", 5355: "llmnr", 5432: "postgres", 5900: "vnc", 5985: "winrm", 6379: "redis", 8080: "http-alt", 8443: "https-alt"}

func protoName(p uint8) string {
	switch p {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 1:
		return "icmp"
	}
	return "other"
}

// service names a flow by its server-side port.
func service(proto uint8, cport, rport uint16) string {
	if proto == 1 {
		return "icmp"
	}
	if proto != 6 && proto != 17 {
		return "ip/" + strconv.Itoa(int(proto))
	}
	if n, ok := wellKnown[rport]; ok {
		return n
	}
	if n, ok := wellKnown[cport]; ok {
		return n
	}
	p := rport
	if cport != 0 && cport < rport {
		p = cport
	}
	return protoName(proto) + "/" + strconv.Itoa(int(p))
}

func flagString(f uint8) string {
	s := ""
	for i, c := range []byte("FSRPAU") {
		if f&(1<<i) != 0 {
			s += string(c)
		}
	}
	return s
}

// Observe accounts one raw IPv4 packet. allowed is the firewall verdict
// (true when the source has no verdict to give).
func (r *Recorder) Observe(raw []byte, allowed bool) {
	if len(raw) < 20 || raw[0]>>4 != 4 {
		return
	}
	if j := r.judge.Load(); j != nil {
		allowed = (*j)(raw)
	}
	ihl := int(raw[0]&0x0F) * 4
	if ihl < 20 || len(raw) < ihl {
		return
	}
	proto := raw[9]
	src, dst := netip.AddrFrom4([4]byte(raw[12:16])), netip.AddrFrom4([4]byte(raw[16:20]))
	size := int(binary.BigEndian.Uint16(raw[2:4]))
	if size < len(raw) {
		size = len(raw)
	}
	var sport, dport uint16
	var flags uint8
	if binary.BigEndian.Uint16(raw[6:8])&0x1FFF == 0 && (proto == 6 || proto == 17) && len(raw) >= ihl+4 {
		sport, dport = binary.BigEndian.Uint16(raw[ihl:ihl+2]), binary.BigEndian.Uint16(raw[ihl+2:ihl+4])
		if proto == 6 && len(raw) >= ihl+14 {
			flags = raw[ihl+13] & 0x3F
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	up := r.subnet.Contains(src) && src != r.host
	if !up && !(r.subnet.Contains(dst) && dst != r.host) {
		return // not this network's traffic
	}
	now := r.now()
	k := flowKey{proto, src, dst, sport, dport}
	if !up {
		k = flowKey{proto, dst, src, dport, sport}
	}

	r.cur.Pkts++
	f := r.flows[k]
	if f == nil && len(r.flows) < maxFlows {
		f = &flow{key: k, first: now}
		r.flows[k] = f
	}
	c := r.clients[k.client]
	if c == nil && len(r.clients) < 4096 {
		c = &client{}
		r.clients[k.client] = c
	}
	if c != nil {
		c.last = now
	}
	if f != nil {
		f.last = now
		f.flags |= flags
	}

	if !allowed {
		r.cur.Drop++
		if f != nil {
			f.dropped++
		}
		if c != nil {
			c.dropped++
		}
	} else {
		add := func(cn *Counter) { cn.Bytes += uint64(size); cn.Pkts++ }
		if up {
			r.cur.Up += uint64(size)
			if f != nil {
				add(&f.up)
			}
			if c != nil {
				add(&c.up)
			}
		} else {
			r.cur.Down += uint64(size)
			if f != nil {
				add(&f.down)
			}
			if c != nil {
				add(&c.down)
			}
		}
		pn := protoName(proto)
		if r.protos[pn] == nil {
			r.protos[pn] = &Counter{}
		}
		add(r.protos[pn])
		sv := service(proto, k.cport, k.rport)
		if r.services[sv] == nil && len(r.services) < 2000 {
			r.services[sv] = &Counter{}
		}
		if s := r.services[sv]; s != nil {
			add(s)
		}
		rm := r.remotes[k.remote]
		if rm == nil && len(r.remotes) < maxRemotes {
			rm = &remoteStat{}
			r.remotes[k.remote] = rm
		}
		if rm != nil {
			add(&rm.Counter)
			rm.last = now
		}
	}

	dir := "down"
	if up {
		dir = "up"
	}
	r.nextID++
	cp := append([]byte(nil), raw...)
	r.raws = append(r.raws, &rawPkt{id: r.nextID, t: now, data: cp, allowed: allowed, up: up, key: k})
	r.rawBytes += len(cp)
	if r.rawBytes > rawMaxBytes || len(r.raws) > rawMaxPkts {
		drop := 0
		for drop < len(r.raws) && (r.rawBytes > rawMaxBytes*9/10 || len(r.raws)-drop > rawMaxPkts*9/10) {
			r.rawBytes -= len(r.raws[drop].data)
			drop++
		}
		r.raws = append([]*rawPkt(nil), r.raws[drop:]...)
	}
	r.packets = append(r.packets, Packet{T: now.UnixMilli(), Dir: dir, Proto: protoName(proto), Src: src.String(), Dst: dst.String(),
		SPort: sport, DPort: dport, Len: size, Flags: flagString(flags), Allowed: allowed, ID: r.nextID})
	if len(r.packets) > packetRing*2 {
		r.packets = append([]Packet{}, r.packets[len(r.packets)-packetRing:]...)
	}

	if r.pcapBuf != nil {
		var h [16]byte
		binary.LittleEndian.PutUint32(h[0:], uint32(now.Unix()))
		binary.LittleEndian.PutUint32(h[4:], uint32(now.Nanosecond()/1000))
		binary.LittleEndian.PutUint32(h[8:], uint32(len(raw)))
		binary.LittleEndian.PutUint32(h[12:], uint32(size))
		_, _ = r.pcapBuf.Write(h[:])
		_, _ = r.pcapBuf.Write(raw)
		r.pcapPkts++
		r.pcapBytes += uint64(len(raw)) + 16
		if r.pcapBytes > pcapMaxSize {
			r.captureStopLocked()
			r.pcapNote = "recording stopped at the 512 MB limit"
		}
	}
}

// Tick closes the current one-second sample and refreshes rates.
func (r *Recorder) Tick(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cur.T = now.Unix()
	r.series = append(r.series, r.cur)
	if len(r.series) > seriesLen {
		r.series = r.series[len(r.series)-seriesLen:]
	}
	r.total.Up += r.cur.Up
	r.total.Down += r.cur.Down
	r.total.Pkts += r.cur.Pkts
	r.total.Drop += r.cur.Drop
	r.cur = Sample{}

	for _, c := range r.clients {
		c.rateUp, c.rateDown = c.up.Bytes-c.prevUp, c.down.Bytes-c.prevDown
		c.prevUp, c.prevDown = c.up.Bytes, c.down.Bytes
		c.flows = 0
	}
	for k, f := range r.flows {
		f.rateUp, f.rateDown = f.up.Bytes-f.prevUp, f.down.Bytes-f.prevDown
		f.prevUp, f.prevDown = f.up.Bytes, f.down.Bytes
		idle := now.Sub(f.last)
		closed := f.flags&0x05 != 0 // FIN or RST seen
		if idle > 90*time.Second || (closed && idle > 15*time.Second) || (f.key.proto != 6 && idle > 45*time.Second) {
			delete(r.flows, k)
			continue
		}
		if c := r.clients[f.key.client]; c != nil {
			c.flows++
		}
	}
	if len(r.remotes) >= maxRemotes {
		for ip, rm := range r.remotes {
			if now.Sub(rm.last) > 10*time.Minute {
				delete(r.remotes, ip)
			}
		}
	}
	if r.pcapBuf != nil {
		_ = r.pcapBuf.Flush()
	}
}

// ---- pcap ----

// CaptureStart begins writing every observed packet to a pcap file
// (link type RAW, opens directly in Wireshark).
func (r *Recorder) CaptureStart(path string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pcapBuf != nil {
		return fmt.Errorf("already recording to %s", r.pcapPath)
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	var h [24]byte
	binary.LittleEndian.PutUint32(h[0:], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(h[4:], 2)
	binary.LittleEndian.PutUint16(h[6:], 4)
	binary.LittleEndian.PutUint32(h[16:], 65535)
	binary.LittleEndian.PutUint32(h[20:], 101) // LINKTYPE_RAW
	r.pcapFile, r.pcapBuf, r.pcapPath = f, bufio.NewWriterSize(f, 1<<16), path
	r.pcapPkts, r.pcapBytes, r.pcapNote = 0, 24, ""
	_, err = r.pcapBuf.Write(h[:])
	return err
}

func (r *Recorder) captureStopLocked() {
	if r.pcapBuf == nil {
		return
	}
	_ = r.pcapBuf.Flush()
	_ = r.pcapFile.Close()
	r.pcapBuf, r.pcapFile = nil, nil
}

// CaptureStop ends the recording and returns the file path.
func (r *Recorder) CaptureStop() (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pcapBuf == nil {
		return r.pcapPath, fmt.Errorf("not recording")
	}
	r.captureStopLocked()
	return r.pcapPath, nil
}

// CapturePath returns the current or most recent recording.
func (r *Recorder) CapturePath() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pcapPath
}

// ---- snapshot ----

type ClientView struct {
	IP       string `json:"ip"`
	Up       uint64 `json:"up"`
	Down     uint64 `json:"down"`
	RateUp   uint64 `json:"rateUp"`
	RateDown uint64 `json:"rateDown"`
	Pkts     uint64 `json:"pkts"`
	Dropped  uint64 `json:"dropped"`
	Flows    int    `json:"flows"`
	LastSeen int64  `json:"lastSeen"`
}

type Named struct {
	Key   string `json:"key"`
	Name  string `json:"name,omitempty"`
	Bytes uint64 `json:"bytes"`
	Pkts  uint64 `json:"pkts"`
}

type FlowView struct {
	Proto    string `json:"proto"`
	Client   string `json:"client"`
	CPort    uint16 `json:"cport"`
	Remote   string `json:"remote"`
	RPort    uint16 `json:"rport"`
	Name     string `json:"name,omitempty"`
	Service  string `json:"service"`
	Up       uint64 `json:"up"`
	Down     uint64 `json:"down"`
	RateUp   uint64 `json:"rateUp"`
	RateDown uint64 `json:"rateDown"`
	Pkts     uint64 `json:"pkts"`
	Dropped  uint64 `json:"dropped"`
	Flags    string `json:"flags"`
	First    int64  `json:"first"`
	Last     int64  `json:"last"`
}

type CaptureView struct {
	Active bool   `json:"active"`
	Path   string `json:"path"`
	Pkts   uint64 `json:"pkts"`
	Bytes  uint64 `json:"bytes"`
	Note   string `json:"note"`
}

type Snapshot struct {
	Source    string       `json:"source"` // engine | sniffer | simulated | none
	Note      string       `json:"note"`
	Series    []Sample     `json:"series"`
	Total     Sample       `json:"total"`
	FlowCount int          `json:"flowCount"`
	Clients   []ClientView `json:"clients"`
	Protos    []Named      `json:"protos"`
	Services  []Named      `json:"services"`
	Remotes   []Named      `json:"remotes"`
	Flows     []FlowView   `json:"flows"`
	Packets   []Packet     `json:"packets"`
	Searched  int          `json:"searched,omitempty"` // packets the filter looked at
	Stored    int          `json:"stored"`
	Capture   CaptureView  `json:"capture"`
}

func topNamed(in []Named, n int) []Named {
	sort.Slice(in, func(i, j int) bool {
		if in[i].Bytes != in[j].Bytes {
			return in[i].Bytes > in[j].Bytes
		}
		return in[i].Key < in[j].Key
	})
	if len(in) > n {
		in = in[:n]
	}
	return in
}

// Snapshot returns the current view. filter, when set, limits the packet
// list to packets whose summary contains every space-separated term.
func (r *Recorder) Snapshot(filter ...string) Snapshot {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := Snapshot{Source: r.source, Note: r.note, Series: append([]Sample{}, r.series...), Total: r.total,
		FlowCount: len(r.flows), Clients: []ClientView{}, Protos: []Named{}, Services: []Named{}, Remotes: []Named{},
		Flows: []FlowView{}, Packets: []Packet{}, Stored: len(r.raws),
		Capture: CaptureView{Active: r.pcapBuf != nil, Path: r.pcapPath, Pkts: r.pcapPkts, Bytes: r.pcapBytes, Note: r.pcapNote}}

	for ip, c := range r.clients {
		s.Clients = append(s.Clients, ClientView{IP: ip.String(), Up: c.up.Bytes, Down: c.down.Bytes, RateUp: c.rateUp, RateDown: c.rateDown,
			Pkts: c.up.Pkts + c.down.Pkts, Dropped: c.dropped, Flows: c.flows, LastSeen: c.last.Unix()})
	}
	sort.Slice(s.Clients, func(i, j int) bool {
		a, b := s.Clients[i], s.Clients[j]
		if a.Up+a.Down != b.Up+b.Down {
			return a.Up+a.Down > b.Up+b.Down
		}
		return a.IP < b.IP
	})
	if len(s.Clients) > 50 {
		s.Clients = s.Clients[:50]
	}
	for k, c := range r.protos {
		s.Protos = append(s.Protos, Named{Key: k, Bytes: c.Bytes, Pkts: c.Pkts})
	}
	s.Protos = topNamed(s.Protos, 4)
	for k, c := range r.services {
		s.Services = append(s.Services, Named{Key: k, Bytes: c.Bytes, Pkts: c.Pkts})
	}
	s.Services = topNamed(s.Services, 8)
	for ip, c := range r.remotes {
		s.Remotes = append(s.Remotes, Named{Key: ip.String(), Name: r.names[ip], Bytes: c.Bytes, Pkts: c.Pkts})
	}
	s.Remotes = topNamed(s.Remotes, 8)

	fl := make([]*flow, 0, len(r.flows))
	for _, f := range r.flows {
		fl = append(fl, f)
	}
	sort.Slice(fl, func(i, j int) bool {
		a, b := fl[i], fl[j]
		if ra, rb := a.rateUp+a.rateDown, b.rateUp+b.rateDown; ra != rb {
			return ra > rb
		}
		if !a.last.Equal(b.last) {
			return a.last.After(b.last)
		}
		return a.key.cport < b.key.cport
	})
	if len(fl) > 200 {
		fl = fl[:200]
	}
	for _, f := range fl {
		s.Flows = append(s.Flows, FlowView{Proto: protoName(f.key.proto), Client: f.key.client.String(), CPort: f.key.cport,
			Remote: f.key.remote.String(), RPort: f.key.rport, Name: r.names[f.key.remote],
			Service: service(f.key.proto, f.key.cport, f.key.rport), Up: f.up.Bytes, Down: f.down.Bytes,
			RateUp: f.rateUp, RateDown: f.rateDown, Pkts: f.up.Pkts + f.down.Pkts, Dropped: f.dropped,
			Flags: flagString(f.flags), First: f.first.Unix(), Last: f.last.Unix()})
	}
	if len(filter) > 0 && strings.TrimSpace(filter[0]) != "" {
		raws := r.raws // eviction copies, so this view stays valid without the lock
		r.mu.Unlock()
		s.Packets, s.Searched = searchPackets(raws, strings.Fields(strings.ToLower(filter[0])))
		r.mu.Lock()
		return s
	}
	from := max(0, len(r.packets)-200)
	for i := from; i < len(r.packets); i++ {
		pk := &r.packets[i]
		if pk.Info == "" {
			if rp, ok := r.rawLocked(pk.ID); ok {
				m := rp.describe()
				pk.App, pk.Info = m.app, m.info
			} else {
				pk.App, pk.Info = pk.Proto, "-"
			}
		}
	}
	s.Packets = append(s.Packets, r.packets[from:]...)
	return s
}

// LearnDNS reads a DNS answer carried in a raw IPv4/UDP packet and remembers
// which name each returned address belongs to.
func (r *Recorder) LearnDNS(raw []byte) {
	if len(raw) < 20 || raw[0]>>4 != 4 || raw[9] != 17 || binary.BigEndian.Uint16(raw[6:8])&0x3FFF != 0 {
		return
	}
	ihl := int(raw[0]&0x0F) * 4
	if ihl < 20 || len(raw) < ihl+8+12 || binary.BigEndian.Uint16(raw[ihl:ihl+2]) != 53 {
		return
	}
	msg := raw[ihl+8:]
	if msg[2]&0x80 == 0 || binary.BigEndian.Uint16(msg[4:6]) != 1 {
		return
	}
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	var labels []string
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
	off += 4
	name := strings.ToLower(strings.Join(labels, "."))
	if name == "" {
		return
	}
	for i := 0; i < an && i < 32; i++ {
		for { // skip the record name
			if off >= len(msg) {
				return
			}
			l := int(msg[off])
			if l&0xC0 == 0xC0 {
				off += 2
				break
			}
			off += 1 + l
			if l == 0 {
				break
			}
		}
		if off+10 > len(msg) {
			return
		}
		typ, rdlen := binary.BigEndian.Uint16(msg[off:off+2]), int(binary.BigEndian.Uint16(msg[off+8:off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return
		}
		if typ == 1 && rdlen == 4 {
			r.Name(netip.AddrFrom4([4]byte(msg[off:off+4])), name)
		}
		off += rdlen
	}
}

func (r *Recorder) rawLocked(id uint64) (*rawPkt, bool) {
	if len(r.raws) == 0 {
		return nil, false
	}
	i := int(id) - int(r.raws[0].id)
	if i < 0 || i >= len(r.raws) || r.raws[i].id != id {
		return nil, false
	}
	return r.raws[i], true
}

// searchBudget bounds how long one packet search may take, so a filter over a
// full store cannot stall the interface. Tests raise it.
var searchBudget = 250 * time.Millisecond

// searchPackets returns up to 200 of the newest stored packets matching all
// terms, within searchBudget, and how many packets it looked at.
func searchPackets(raws []*rawPkt, terms []string) ([]Packet, int) {
	deadline := time.Now().Add(searchBudget)
	var picked []Packet
	n := 0
	for i := len(raws) - 1; i >= 0 && len(picked) < 200; i-- {
		if n&255 == 0 && n > 0 && time.Now().After(deadline) {
			break
		}
		n++
		m := raws[i].describe()
		ok := true
		for _, t := range terms {
			if !strings.Contains(m.hay, t) {
				ok = false
				break
			}
		}
		if ok {
			picked = append(picked, raws[i].view())
		}
	}
	out := make([]Packet, 0, len(picked))
	for i := len(picked) - 1; i >= 0; i-- {
		out = append(out, picked[i])
	}
	return out, n
}

// RawPacket is a stored packet with its capture details.
type RawPacket struct {
	ID      uint64
	T       time.Time
	Data    []byte
	Allowed bool
	Up      bool
}

// Raw returns a stored packet by id.
func (r *Recorder) Raw(id uint64) (RawPacket, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.rawLocked(id)
	if !ok {
		return RawPacket{}, false
	}
	return RawPacket{p.id, p.t, p.data, p.allowed, p.up}, true
}

// Conversation returns every stored packet of the connection packet id
// belongs to, oldest first, and whether older packets were already evicted.
func (r *Recorder) Conversation(id uint64) (pkts []RawPacket, truncated bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.rawLocked(id)
	if !ok {
		return nil, false
	}
	for _, x := range r.raws {
		if x.key == p.key {
			pkts = append(pkts, RawPacket{x.id, x.t, x.data, x.allowed, x.up})
		}
	}
	if f := r.flows[p.key]; f != nil && len(r.raws) > 0 && f.first.Before(r.raws[0].t) {
		truncated = true
	}
	return pkts, truncated
}

// SetJudge makes the recorder ask f for every packet's verdict instead of
// trusting the source. Dry-run uses it to run the real rule engine on
// simulated traffic.
func (r *Recorder) SetJudge(f func(raw []byte) bool) { r.judge.Store(&f) }
