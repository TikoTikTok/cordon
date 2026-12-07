// Package core reconciles the saved configuration with the running system:
// adapter state, packet engine, DHCP and DNS for every network.
package core

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cordon/internal/dhcp"
	"cordon/internal/dns"
	"cordon/internal/fw"
	"cordon/internal/model"
	"cordon/internal/sysnet"
	"cordon/internal/traffic"
)

const Version = "0.1.0"

type Event struct {
	Time  time.Time `json:"t"`
	Level string    `json:"level"` // info | ok | warn | error
	Src   string    `json:"src"`
	Net   string    `json:"net"`
	Msg   string    `json:"msg"`
}

type runtime struct {
	simEngine    bool // dry-run: the rule engine judges simulated packets, nothing is intercepted
	id           string
	status       string // stopped | starting | running | degraded | error
	err          string
	sysKey       string
	alias        string
	uplinkActive bool
	uplinkHeld   string

	dhcp     *dhcp.Server
	dhcpRef  atomic.Pointer[dhcp.Server] // read by the packet path without m.mu
	dhcpBind string
	dhcpErr  string

	dns     *dns.Server
	dnsBind string
	dnsErr  string

	filter    *fw.Filter
	engine    *fw.Engine
	engineKey string
	fwErr     string

	traffic    *traffic.Recorder
	trafficRef atomic.Pointer[traffic.Recorder] // read by DNS without m.mu
	trafficKey string
	sniffer    *traffic.Sniffer
	simStop    chan struct{}
	linkUp     bool
}

type Manager struct {
	mu   sync.Mutex // config, runtimes, events, probe
	opMu sync.Mutex // serializes slow apply / stop operations

	cfgPath  string
	dataDir  string
	cfg      *model.Config
	sys      *sysnet.Sys
	rts      map[string]*runtime
	events   []Event
	probe    *sysnet.Probe
	probeErr string
	engine   string // "" when available, else the reason it is not

	capRuleOn atomic.Bool

	DryRun   bool
	Elevated bool
}

func New(dataDir string, dryRun, elevated bool) (*Manager, error) {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, err
	}
	m := &Manager{cfgPath: filepath.Join(dataDir, "config.json"), dataDir: dataDir, rts: map[string]*runtime{},
		DryRun: dryRun, Elevated: elevated, probe: &sysnet.Probe{}}
	cfg, err := model.Load(m.cfgPath)
	if err != nil {
		return nil, err
	}
	m.cfg = cfg
	m.sys = &sysnet.Sys{DryRun: dryRun, Log: func(level, msg string) { m.Log(level, "system", "", msg) }}
	exe, _ := os.Executable()
	dir := filepath.Dir(exe)
	if err := fw.Load(dir, filepath.Join(dir, "windivert"), dataDir); err != nil && !dryRun {
		m.engine = err.Error()
	}
	return m, nil
}

func (m *Manager) Log(level, src, net, msg string) {
	m.mu.Lock()
	m.events = append(m.events, Event{Time: time.Now(), Level: level, Src: src, Net: net, Msg: msg})
	if len(m.events) > 600 {
		m.events = append([]Event{}, m.events[len(m.events)-500:]...)
	}
	m.mu.Unlock()
	fmt.Printf("%s  %-5s %-7s %s\n", time.Now().Format("15:04:05"), level, src, msg)
}

func (m *Manager) find(id string) *model.Network {
	for _, n := range m.cfg.Networks {
		if n.ID == id {
			return n
		}
	}
	return nil
}

func (m *Manager) rt(id string) *runtime {
	r := m.rts[id]
	if r == nil {
		r = &runtime{id: id, status: "stopped"}
		m.rts[id] = r
	}
	return r
}

func (m *Manager) set(f func()) {
	m.mu.Lock()
	f()
	m.mu.Unlock()
}

func (m *Manager) RefreshProbe() {
	p, err := m.sys.Probe()
	m.mu.Lock()
	if err != nil {
		m.probeErr = err.Error()
	} else {
		m.probe, m.probeErr = p, ""
	}
	m.mu.Unlock()
}

// Startup brings every enabled network up and makes sure disabled ones have
// no leftover uplink from a previous run.
func (m *Manager) Startup() {
	go m.RefreshProbe()
	m.mu.Lock()
	ids := []string{}
	for _, n := range m.cfg.Networks {
		ids = append(ids, n.ID)
	}
	m.mu.Unlock()
	for _, id := range ids {
		m.Apply(id)
	}
	go func() {
		for {
			time.Sleep(8 * time.Second)
			m.RefreshProbe()
			m.recover()
			reapMonitors()
		}
	}()
}

// recover re-applies enabled networks that are not fully up once their adapter
// has a link, so plugging the cable in is enough to bring a network to life.
func (m *Manager) recover() {
	m.mu.Lock()
	if m.probe == nil {
		m.mu.Unlock()
		return
	}
	up := map[string]bool{}
	for _, a := range m.probe.Adapters {
		up[a.Name] = a.Status == "Up"
	}
	var ids []string
	for _, n := range m.cfg.Networks {
		rt := m.rt(n.ID)
		was := rt.linkUp
		rt.linkUp = up[n.Adapter]
		if !n.Enabled || !rt.linkUp {
			continue
		}
		if !was { // only on the transition, so a lasting error is not retried forever
			ids = append(ids, n.ID)
		}
	}
	m.mu.Unlock()
	for _, id := range ids {
		m.Apply(id)
	}
}

func (m *Manager) stopServices(rt *runtime) {
	m.mu.Lock()
	d, q, e := rt.dhcp, rt.dns, rt.engine
	rt.dhcp, rt.dns, rt.engine, rt.filter, rt.simEngine = nil, nil, nil, nil, false
	rt.dhcpRef.Store(nil)
	rt.dhcpBind, rt.dnsBind, rt.engineKey = "", "", ""
	rt.dhcpErr, rt.dnsErr, rt.fwErr = "", "", ""
	m.mu.Unlock()
	if d != nil {
		d.Stop()
	}
	if q != nil {
		q.Stop()
	}
	if e != nil {
		e.Stop()
	}
	m.stopTraffic(rt)
}

func (m *Manager) stopTraffic(rt *runtime) {
	m.mu.Lock()
	rec, sn, sim := rt.traffic, rt.sniffer, rt.simStop
	rt.traffic, rt.sniffer, rt.simStop, rt.trafficKey = nil, nil, nil, ""
	rt.trafficRef.Store(nil)
	m.mu.Unlock()
	if sn != nil {
		sn.Stop()
	}
	if sim != nil {
		close(sim)
	}
	if rec != nil {
		rec.Stop()
	}
}

// applyTraffic makes sure the network has a recorder and that exactly one
// packet source feeds it: the packet engine when it runs, otherwise a
// driverless capture (or made-up traffic in dry-run mode).
func (m *Manager) applyTraffic(rt *runtime, n *model.Network, enforcing bool) {
	host := n.HostAddr()
	key := n.Subnet().String() + "|" + n.HostIP
	if rt.traffic == nil || rt.trafficKey != key {
		m.stopTraffic(rt)
		rec := traffic.New(n.Subnet(), host)
		rec.Start()
		m.set(func() { rt.traffic, rt.trafficKey = rec, key })
		rt.trafficRef.Store(rec)
	}
	rec := rt.traffic
	stopSniffer := func() {
		m.mu.Lock()
		sn := rt.sniffer
		rt.sniffer = nil
		m.mu.Unlock()
		if sn != nil {
			sn.Stop()
		}
	}
	switch {
	case enforcing && rt.engine != nil:
		stopSniffer()
		rt.engine.SetTap(rec.Observe)
		rec.SetSource("engine", "")
	case m.DryRun:
		if rt.simStop == nil {
			ch := make(chan struct{})
			m.set(func() { rt.simStop = ch })
			go traffic.Simulate(rec, func() []netip.Addr {
				var out []netip.Addr
				if d := rt.dhcpRef.Load(); d != nil {
					for _, l := range d.Leases() {
						if ip, err := netip.ParseAddr(l.IP); err == nil {
							out = append(out, ip)
						}
					}
				}
				return out
			}, ch)
		}
		host := n.HostAddr()
		rec.SetJudge(func(raw []byte) bool {
			m.mu.Lock()
			f := rt.filter
			m.mu.Unlock()
			p, ok := fw.Parse(raw)
			if f == nil || !ok {
				return true
			}
			chain := fw.Forward
			switch {
			case p.Dst == host || p.Dst.IsMulticast() || p.Dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
				chain = fw.Input
			case p.Src == host:
				chain = fw.Output
			}
			return f.Decide(chain, p, time.Now()).Allow
		})
		rec.SetSource("simulated", "Dry-run mode: this traffic is made up so the page can be explored. It is not real.")
	case rt.sniffer == nil:
		sn, err := m.sniff(host, func(raw []byte) { rec.Observe(raw, true) })
		if err != nil {
			rec.SetSource("none", "Traffic capture could not start: "+err.Error())
			m.Log("warn", "traffic", n.Name, "capture could not start: "+err.Error())
			return
		}
		m.set(func() { rt.sniffer = sn })
		rec.SetSource("sniffer", "Driverless capture: shows what this adapter sees, without firewall verdicts. Windows Firewall can hide some inbound packets; install the packet engine for the complete picture.")
		m.Log("ok", "traffic", n.Name, "driverless capture started on "+host.String())
	}
}

// Traffic returns the live traffic snapshot of a network.
// recFor picks the recorder of a Cordon network, or of a watched adapter
// when adapter is not empty.
func (m *Manager) recFor(id, adapter string) (*traffic.Recorder, string, error) {
	if adapter != "" {
		rec, err := m.watch(adapter)
		return rec, adapter, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	name := "network"
	if n := m.find(id); n != nil {
		name = n.Name
	}
	if rt := m.rts[id]; rt != nil && rt.traffic != nil {
		return rt.traffic, name, nil
	}
	return nil, name, errors.New("the network is not running")
}

func (m *Manager) Traffic(id, adapter, filter string) (traffic.Snapshot, error) {
	rec, _, err := m.recFor(id, adapter)
	if err != nil {
		return traffic.Snapshot{}, err
	}
	return rec.Snapshot(filter), nil
}

// Capture starts or stops pcap recording and returns the file path.
func (m *Manager) Capture(id, adapter string, on bool) (string, error) {
	rec, name, err := m.recFor(id, adapter)
	if err != nil {
		return "", err
	}
	if !on {
		path, err := rec.CaptureStop()
		if err == nil {
			m.Log("info", "traffic", name, "recording saved to "+path)
		}
		return path, err
	}
	dir := filepath.Join(m.dataDir, "captures")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	safe := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' {
			return r
		}
		return '-'
	}, name)
	path := filepath.Join(dir, safe+"-"+time.Now().Format("20060102-150405")+".pcap")
	if err := rec.CaptureStart(path); err != nil {
		return "", err
	}
	m.Log("info", "traffic", name, "recording packets to "+path)
	return path, nil
}

// RevealCapture shows the latest recording in File Explorer.
func (m *Manager) RevealCapture(id, adapter string) error {
	rec, _, _ := m.recFor(id, adapter)
	target := filepath.Join(m.dataDir, "captures")
	if rec != nil && rec.CapturePath() != "" {
		return exec.Command("explorer.exe", "/select,"+rec.CapturePath()).Start()
	}
	_ = os.MkdirAll(target, 0o755)
	return exec.Command("explorer.exe", target).Start()
}

// stop must be called with opMu held.
func (m *Manager) stop(rt *runtime, n *model.Network) {
	wasUp := rt.status != "stopped"
	m.stopServices(rt)
	alias := rt.alias
	if alias == "" {
		alias = n.Adapter
	}
	var err error
	if alias != "" && (wasUp || !m.DryRun) {
		err = m.sys.Teardown(rt.id, alias)
	}
	m.set(func() {
		rt.status, rt.err, rt.sysKey, rt.uplinkActive, rt.uplinkHeld = "stopped", "", "", false, ""
		if err != nil {
			rt.err = err.Error()
		}
	})
	if wasUp {
		m.Log("info", "system", n.Name, "network stopped; uplink closed")
	}
}

func (m *Manager) devices(n *model.Network) (reserved map[netip.Addr]bool, blockedIP map[netip.Addr]bool, blockedMAC map[string]bool) {
	reserved, blockedIP, blockedMAC = map[netip.Addr]bool{}, map[netip.Addr]bool{}, map[string]bool{}
	for _, d := range n.Devices {
		ip, err := netip.ParseAddr(d.IP)
		if err == nil {
			reserved[ip] = true
		}
		if d.Blocked {
			blockedMAC[d.MAC] = true
			if err == nil {
				blockedIP[ip] = true
			}
		}
	}
	return
}

func (m *Manager) compile(rt *runtime, n *model.Network) *fw.Policy {
	pol := fw.Compile(n)
	reserved, blockedIP, blockedMAC := m.devices(n)
	sub := n.Subnet()
	pol.Blocked = func(ip netip.Addr) bool {
		if !sub.Contains(ip) {
			return false
		}
		if blockedIP[ip] {
			return true
		}
		if len(blockedMAC) == 0 {
			return false
		}
		if d := rt.dhcpRef.Load(); d != nil {
			if mac, ok := d.MACFor(ip); ok {
				return blockedMAC[mac]
			}
		}
		return false
	}
	pol.Known = func(ip netip.Addr) bool {
		if reserved[ip] {
			return true
		}
		if d := rt.dhcpRef.Load(); d != nil {
			_, ok := d.MACFor(ip)
			return ok
		}
		return false
	}
	return pol
}

// applyEngine reports whether the packet firewall is enforcing afterwards.
func (m *Manager) applyEngine(rt *runtime, n *model.Network) bool {
	stopEngine := func(reason string) {
		m.mu.Lock()
		e := rt.engine
		rt.engine, rt.filter, rt.engineKey, rt.fwErr, rt.simEngine = nil, nil, "", reason, false
		m.mu.Unlock()
		if e != nil {
			e.Stop()
		}
	}
	if !n.Firewall.Enabled {
		stopEngine("")
		return false
	}
	pol := m.compile(rt, n)
	key := n.Subnet().String()
	if rt.enforcing() && rt.engineKey == key {
		rt.filter.SetPolicy(pol)
		return true
	}
	stopEngine("")
	if m.engine != "" {
		m.set(func() { rt.fwErr = m.engine })
		return false
	}
	if m.DryRun {
		f := fw.NewFilter(pol)
		m.set(func() { rt.filter, rt.simEngine, rt.engineKey, rt.fwErr = f, true, key, "" })
		m.Log("ok", "firewall", n.Name, "dry-run: rule engine judging simulated traffic on "+key+" (nothing is intercepted)")
		return true
	}
	f := fw.NewFilter(pol)
	e, err := fw.Start(f, n.Subnet())
	if err != nil {
		m.set(func() { rt.fwErr = err.Error() })
		m.Log("error", "firewall", n.Name, "packet engine failed to start: "+err.Error())
		return false
	}
	m.set(func() { rt.filter, rt.engine, rt.engineKey, rt.fwErr = f, e, key, "" })
	m.Log("ok", "firewall", n.Name, "packet engine enforcing on "+key)
	return true
}

func buildPlan(n *model.Network, uplink bool) sysnet.Plan {
	p := sysnet.Plan{ID: n.ID, Name: n.Name, Alias: n.Adapter, ManageIP: n.ManageIP, IP: n.HostIP, Prefix: n.Prefix,
		Subnet: n.Subnet().String(), Uplink: uplink, WFRules: []sysnet.WFRule{}}
	if n.DHCP.Enabled {
		p.WFRules = append(p.WFRules, sysnet.WFRule{Name: "DHCP server", Proto: "UDP", Ports: []string{"67"}})
	}
	if !n.Firewall.Enabled || n.Firewall.DefaultInput == "allow" {
		p.WFRules = append(p.WFRules, sysnet.WFRule{Name: "all inbound", Proto: "Any"})
		return p
	}
	for _, r := range n.Firewall.Rules {
		if !r.Enabled || r.Chain != "input" || r.Action != "allow" {
			continue
		}
		remote := ""
		if src, err := n.ParseAddr(r.Src); err == nil && !src.Any {
			remote = src.String()
		}
		var ports []string
		if r.Ports != "" {
			ports = strings.Split(r.Ports, ",")
		}
		var protos []string
		switch r.Proto {
		case "tcp":
			protos = []string{"TCP"}
		case "udp":
			protos = []string{"UDP"}
		case "tcp+udp":
			protos = []string{"TCP", "UDP"}
		case "icmp":
			protos = []string{"ICMPv4"}
		default:
			if len(ports) > 0 {
				protos = []string{"TCP", "UDP"}
			} else {
				protos = []string{"Any"}
			}
		}
		for _, pr := range protos {
			p.WFRules = append(p.WFRules, sysnet.WFRule{Name: r.Name, Proto: pr, Ports: ports, Remote: remote})
		}
	}
	return p
}

// Apply reconciles one network with its saved configuration.
func (m *Manager) Apply(id string) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	n := m.find(id)
	if n == nil {
		m.mu.Unlock()
		return
	}
	n = n.Clone()
	rt := m.rt(id)
	m.mu.Unlock()

	if !n.Enabled {
		m.stop(rt, n)
		return
	}
	fresh := rt.status == "stopped" || rt.status == "error"
	m.set(func() { rt.status, rt.err = "starting", "" })

	// 1. Packet engine first, so the uplink decision rests on real enforcement.
	enforcing := m.applyEngine(rt, n)

	// 2. Uplink is opened only when asked for and filtered (or explicitly waived).
	uplink, held := false, ""
	if n.Uplink.Enabled {
		switch {
		case enforcing || n.Uplink.AllowUnfiltered:
			uplink = true
		case !n.Firewall.Enabled:
			held = "the firewall is disabled; enable it or allow an unfiltered uplink"
		default:
			held = "the packet engine is not enforcing forward rules"
		}
	}

	// 3. Host state: address, forwarding, NAT, Windows Firewall mirror.
	plan := buildPlan(n, uplink)
	if key := plan.Key(); key != rt.sysKey {
		if err := m.sys.Apply(plan); err != nil {
			m.stopServices(rt)
			_ = m.sys.Teardown(n.ID, n.Adapter)
			m.set(func() { rt.status, rt.err, rt.sysKey, rt.uplinkActive = "error", err.Error(), "", false })
			m.Log("error", "system", n.Name, err.Error())
			return
		}
		m.set(func() { rt.sysKey = key })
		go m.RefreshProbe()
	}
	if uplink != rt.uplinkActive {
		if uplink {
			m.Log("warn", "system", n.Name, "uplink OPEN: "+n.Subnet().String()+" can reach outside networks")
		} else if !fresh {
			m.Log("ok", "system", n.Name, "uplink closed: network is isolated")
		}
	}
	if held != "" && held != rt.uplinkHeld {
		m.Log("warn", "system", n.Name, "uplink held closed: "+held)
	}
	m.set(func() { rt.alias, rt.uplinkActive, rt.uplinkHeld = n.Adapter, uplink, held })

	host := n.HostAddr()
	bind, dhcpPort, dnsPort := host, 67, 53
	if m.DryRun {
		bind, dhcpPort, dnsPort = netip.MustParseAddr("127.0.0.1"), 6767, 5454
	}

	// 4. DHCP
	m.applyDHCP(rt, n, uplink, bind, dhcpPort)
	// 5. DNS
	m.applyDNS(rt, n, uplink, bind, dnsPort)
	// 6. Traffic monitor
	m.applyTraffic(rt, n, enforcing)

	m.mu.Lock()
	rt.status = "running"
	if rt.dhcpErr != "" || rt.dnsErr != "" || held != "" {
		rt.status = "degraded"
	}
	m.mu.Unlock()
	if fresh {
		m.Log("ok", "system", n.Name, fmt.Sprintf("network up on %q as %s/%d", n.Adapter, n.HostIP, n.Prefix))
	}
}

func (m *Manager) applyDHCP(rt *runtime, n *model.Network, uplink bool, bind netip.Addr, port int) {
	if !n.DHCP.Enabled {
		m.mu.Lock()
		d := rt.dhcp
		rt.dhcp, rt.dhcpBind, rt.dhcpErr = nil, "", ""
		rt.dhcpRef.Store(nil)
		m.mu.Unlock()
		if d != nil {
			d.Stop()
		}
		return
	}
	host := n.HostAddr()
	cfg := dhcp.Config{ServerIP: host, Subnet: n.Subnet(), Lease: time.Duration(n.DHCP.LeaseSeconds) * time.Second,
		Domain: n.DHCP.Domain, KnownOnly: n.DHCP.Mode == "known", Devices: map[string]dhcp.Device{}}
	cfg.PoolStart, _ = netip.ParseAddr(n.DHCP.PoolStart)
	cfg.PoolEnd, _ = netip.ParseAddr(n.DHCP.PoolEnd)
	switch n.DHCP.Gateway {
	case "auto":
		if uplink {
			cfg.Router = host
		}
	case "none":
	default:
		cfg.Router, _ = netip.ParseAddr(n.DHCP.Gateway)
	}
	for _, s := range n.DHCP.DNSServers {
		if a, err := netip.ParseAddr(s); err == nil {
			cfg.DNS = append(cfg.DNS, a)
		}
	}
	if len(cfg.DNS) == 0 && n.DNS.Enabled {
		cfg.DNS = []netip.Addr{host}
	}
	for _, d := range n.Devices {
		ip, _ := netip.ParseAddr(d.IP)
		cfg.Devices[d.MAC] = dhcp.Device{IP: ip, Blocked: d.Blocked, Name: d.Name}
	}

	srv := rt.dhcp
	if srv == nil {
		name := n.Name
		srv = dhcp.New(filepath.Join(m.dataDir, "leases-"+n.ID+".json"),
			func(level, msg string) { m.Log(level, "dhcp", name, msg) })
		srv.ReplyToSender = m.DryRun
		m.set(func() { rt.dhcp = srv })
		rt.dhcpRef.Store(srv)
	}
	srv.SetConfig(cfg)
	want := fmt.Sprintf("%s:%d", bind, port)
	if rt.dhcpBind == want && srv.Running() {
		return
	}
	srv.Stop()
	err := srv.Start(bind, port)
	m.set(func() {
		rt.dhcpBind, rt.dhcpErr = want, ""
		if err != nil {
			rt.dhcpBind, rt.dhcpErr = "", err.Error()
		}
	})
	if err != nil {
		m.Log("error", "dhcp", n.Name, err.Error())
	} else {
		m.Log("ok", "dhcp", n.Name, fmt.Sprintf("serving %s – %s on %s", n.DHCP.PoolStart, n.DHCP.PoolEnd, want))
	}
}

func (m *Manager) applyDNS(rt *runtime, n *model.Network, uplink bool, bind netip.Addr, port int) {
	if !n.DNS.Enabled {
		m.mu.Lock()
		q := rt.dns
		rt.dns, rt.dnsBind, rt.dnsErr = nil, "", ""
		m.mu.Unlock()
		if q != nil {
			q.Stop()
		}
		return
	}
	host, domain := n.HostAddr(), n.DHCP.Domain
	static := map[string]netip.Addr{"cordon": host}
	add := func(name string, ip netip.Addr) {
		name = strings.ToLower(name)
		static[name] = ip
		if domain != "" && !strings.Contains(name, ".") {
			static[name+"."+domain] = ip
		}
	}
	add("cordon", host)
	for _, d := range n.Devices {
		if ip, err := netip.ParseAddr(d.IP); err == nil && d.Name != "" {
			add(strings.ReplaceAll(d.Name, " ", "-"), ip)
		}
	}
	for _, r := range n.DNS.Records {
		if ip, err := netip.ParseAddr(r.IP); err == nil {
			add(r.Name, ip)
		}
	}
	cfg := dns.Config{Upstreams: n.DNS.Upstreams, Blocklist: n.DNS.Blocklist,
		Forward: n.DNS.Forward == "always" || (n.DNS.Forward == "uplink" && uplink)}
	cfg.Sinkhole, _ = netip.ParseAddr(n.DNS.Sinkhole)
	cfg.OnAnswer = func(name string, ip netip.Addr) {
		if rec := rt.trafficRef.Load(); rec != nil {
			rec.Name(ip, name)
		}
	}
	cfg.Resolve = func(name string) (netip.Addr, bool) {
		if ip, ok := static[name]; ok {
			return ip, true
		}
		d := rt.dhcpRef.Load()
		if d == nil {
			return netip.Addr{}, false
		}
		short := name
		if domain != "" {
			short = strings.TrimSuffix(name, "."+domain)
		}
		for _, l := range d.Leases() {
			if l.Hostname != "" && strings.EqualFold(l.Hostname, short) {
				ip, err := netip.ParseAddr(l.IP)
				return ip, err == nil
			}
		}
		return netip.Addr{}, false
	}

	srv := rt.dns
	if srv == nil {
		srv = dns.New()
		m.set(func() { rt.dns = srv })
	}
	srv.SetConfig(cfg)
	want := fmt.Sprintf("%s:%d", bind, port)
	if rt.dnsBind == want && srv.Running() {
		return
	}
	srv.Stop()
	err := srv.Start(bind, port)
	m.set(func() {
		rt.dnsBind, rt.dnsErr = want, ""
		if err != nil {
			rt.dnsBind, rt.dnsErr = "", err.Error()
		}
	})
	if err != nil {
		m.Log("error", "dns", n.Name, err.Error())
	} else {
		m.Log("ok", "dns", n.Name, "resolver listening on "+want)
	}
}

// ---- configuration changes ----

func (m *Manager) SaveNetwork(n *model.Network) error {
	if err := n.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	idx := -1
	for i, e := range m.cfg.Networks {
		if e.ID == n.ID {
			idx = i
		} else if n.Enabled && e.Enabled && e.Adapter == n.Adapter {
			m.mu.Unlock()
			return fmt.Errorf("adapter %q is already used by network %q", n.Adapter, e.Name)
		}
	}
	if idx < 0 {
		m.mu.Unlock()
		return errors.New("network not found")
	}
	old := m.cfg.Networks[idx]
	rt := m.rt(n.ID)
	moved := rt.status != "stopped" && old.Adapter != n.Adapter
	m.cfg.Networks[idx] = n
	err := model.Save(m.cfgPath, m.cfg)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	go func() {
		if moved { // leave nothing behind on the previous adapter
			m.opMu.Lock()
			m.stop(rt, old)
			m.opMu.Unlock()
		}
		m.Apply(n.ID)
	}()
	return nil
}

func (m *Manager) CreateNetwork() (*model.Network, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := model.NewNetwork()
	n.Name = fmt.Sprintf("Lab network %d", len(m.cfg.Networks)+1)
	// Pick a subnet no other network uses.
	for third := 77; third < 250; third++ {
		cand := fmt.Sprintf("10.%d.0.", third)
		used := false
		for _, e := range m.cfg.Networks {
			used = used || strings.HasPrefix(e.HostIP, cand)
		}
		if !used {
			n.HostIP, n.DHCP.PoolStart, n.DHCP.PoolEnd = cand+"1", cand+"100", cand+"200"
			break
		}
	}
	m.cfg.Networks = append(m.cfg.Networks, n)
	return n, model.Save(m.cfgPath, m.cfg)
}

func (m *Manager) DeleteNetwork(id string) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	n := m.find(id)
	if n == nil {
		m.mu.Unlock()
		return errors.New("network not found")
	}
	rt := m.rt(id)
	m.mu.Unlock()
	m.stop(rt, n)
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, e := range m.cfg.Networks {
		if e.ID == id {
			m.cfg.Networks = append(m.cfg.Networks[:i], m.cfg.Networks[i+1:]...)
			break
		}
	}
	delete(m.rts, id)
	_ = os.Remove(filepath.Join(m.dataDir, "leases-"+id+".json"))
	return model.Save(m.cfgPath, m.cfg)
}

// Release stops the network and hands the adapter back to automatic addressing.
func (m *Manager) Release(id string) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	n := m.find(id)
	if n == nil {
		m.mu.Unlock()
		return errors.New("network not found")
	}
	n.Enabled = false
	_ = model.Save(m.cfgPath, m.cfg)
	c := n.Clone()
	rt := m.rt(id)
	m.mu.Unlock()
	m.stop(rt, c)
	if c.Adapter == "" {
		return nil
	}
	err := m.sys.Release(c.Adapter, c.HostIP)
	if err == nil {
		m.Log("info", "system", c.Name, fmt.Sprintf("adapter %q released back to automatic addressing", c.Adapter))
	}
	go m.RefreshProbe()
	return err
}

func (m *Manager) DeleteLease(id, mac string) {
	m.mu.Lock()
	rt := m.rts[id]
	var d *dhcp.Server
	if rt != nil {
		d = rt.dhcp
	}
	m.mu.Unlock()
	if d != nil {
		d.DeleteLease(mac)
	}
}

func (m *Manager) CreateSwitch(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("switch name is required")
	}
	err := m.sys.CreateSwitch(name)
	m.RefreshProbe()
	return err
}

func (m *Manager) Export() *model.Config {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := &model.Config{Version: m.cfg.Version}
	for _, n := range m.cfg.Networks {
		c.Networks = append(c.Networks, n.Clone())
	}
	return c
}

// Import replaces the whole configuration. Imported networks start disabled
// so nothing touches an adapter until the user reviews and starts them.
func (m *Manager) Import(c *model.Config) error {
	if len(c.Networks) == 0 {
		return errors.New("the file contains no networks")
	}
	seen := map[string]bool{}
	for _, n := range c.Networks {
		n.Enabled = false
		if err := n.Validate(); err != nil {
			return fmt.Errorf("network %q: %w", n.Name, err)
		}
		if seen[n.ID] {
			n.ID = model.NewID()
		}
		seen[n.ID] = true
	}
	m.Shutdown()
	m.mu.Lock()
	m.cfg = &model.Config{Version: 1, Networks: c.Networks}
	m.rts = map[string]*runtime{}
	err := model.Save(m.cfgPath, m.cfg)
	m.mu.Unlock()
	m.Log("info", "system", "", fmt.Sprintf("imported %d network(s); all are stopped until you start them", len(c.Networks)))
	return err
}

// Shutdown stops every network and closes every uplink.
func (m *Manager) Shutdown() {
	stopMonitors()
	if m.capRuleOn.Swap(false) {
		if exe, err := os.Executable(); err == nil {
			_ = m.sys.CaptureRule(false, exe)
		}
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	type item struct {
		rt *runtime
		n  *model.Network
	}
	var items []item
	for _, n := range m.cfg.Networks {
		if rt := m.rts[n.ID]; rt != nil && rt.status != "stopped" {
			items = append(items, item{rt, n.Clone()})
		}
	}
	m.mu.Unlock()
	for _, it := range items {
		m.stop(it.rt, it.n)
	}
}

// enforcing reports whether a rule engine judges this network's packets:
// the WinDivert engine, or in dry-run the same rules on simulated traffic.
func (rt *runtime) enforcing() bool { return rt.engine != nil || rt.simEngine }
