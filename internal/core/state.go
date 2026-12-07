package core

import (
	"strings"

	"cordon/internal/dhcp"
	"cordon/internal/dns"
	"cordon/internal/fw"
	"cordon/internal/model"
	"cordon/internal/sysnet"
)

type Warning struct {
	Level string `json:"level"` // warn | error | info
	Msg   string `json:"msg"`
}

type DHCPState struct {
	Running bool         `json:"running"`
	Error   string       `json:"error"`
	Bind    string       `json:"bind"`
	Leases  []dhcp.Lease `json:"leases"`
	Stats   dhcp.Stats   `json:"stats"`
}

type DNSState struct {
	Running bool        `json:"running"`
	Error   string      `json:"error"`
	Bind    string      `json:"bind"`
	Stats   dns.Stats   `json:"stats"`
	Recent  []dns.Query `json:"recent"`
}

type FWState struct {
	Running   bool   `json:"running"`
	Simulated bool   `json:"simulated"`
	Error     string `json:"error"`
	fw.Snapshot
}

type Runtime struct {
	Status       string    `json:"status"`
	Error        string    `json:"error"`
	UplinkActive bool      `json:"uplinkActive"`
	UplinkHeld   string    `json:"uplinkHeld"`
	DHCP         DHCPState `json:"dhcp"`
	DNS          DNSState  `json:"dns"`
	FW           FWState   `json:"fw"`
	Warnings     []Warning `json:"warnings"`
}

type NetState struct {
	Config  *model.Network `json:"config"`
	Runtime Runtime        `json:"runtime"`
}

type AppState struct {
	Version      string `json:"version"`
	Elevated     bool   `json:"elevated"`
	DryRun       bool   `json:"dryRun"`
	EngineReady  bool   `json:"engineReady"`
	EngineDetail string `json:"engineDetail"`
	HyperV       bool   `json:"hyperv"`
	DataDir      string `json:"dataDir"`
	ProbeError   string `json:"probeError"`
}

type State struct {
	App      AppState         `json:"app"`
	Adapters []sysnet.Adapter `json:"adapters"`
	Networks []NetState       `json:"networks"`
	Events   []Event          `json:"events"`
}

func (m *Manager) warnings(n *model.Network, rt *runtime) []Warning {
	w := []Warning{}
	add := func(level, msg string) { w = append(w, Warning{level, msg}) }
	if !m.Elevated && !m.DryRun {
		add("error", "Cordon is not running as administrator, so it cannot change adapters, NAT or firewall state.")
	}
	if m.DryRun {
		add("info", "Dry-run mode: no system changes are made. DHCP and DNS listen on 127.0.0.1 test ports.")
	}
	if n.Adapter == "" {
		add("warn", "No adapter selected. Choose one on the Network page.")
		return w
	}
	var ad *sysnet.Adapter
	for i := range m.probe.Adapters {
		if m.probe.Adapters[i].Name == n.Adapter {
			ad = &m.probe.Adapters[i]
		}
	}
	if ad == nil && len(m.probe.Adapters) == 0 {
		// adapters have not been read yet
	} else if ad == nil {
		add("error", "Adapter \""+n.Adapter+"\" does not exist on this machine right now.")
	} else {
		if ad.Status != "Up" && rt.status != "stopped" {
			add("warn", "Adapter \""+n.Adapter+"\" is "+strings.ToLower(ad.Status)+": nothing can connect until its link is up.")
		}
		desc := strings.ToLower(ad.Desc)
		if strings.Contains(desc, "vmnet8") {
			add("warn", "VMnet8 is VMware's NAT network: VMware's own NAT service gives guests internet access no matter what Cordon does. Use a host-only VMnet for real isolation.")
		}
		// In dry-run Cordon's DHCP answers only on 127.0.0.1, so it cannot clash with VMware's.
		if strings.Contains(desc, "vmware") && n.DHCP.Enabled && !m.DryRun {
			for _, s := range m.probe.Services {
				if s.Name == "VMnetDHCP" && s.Status == "Running" {
					add("warn", "VMware's DHCP service is running. Turn off \"Use local DHCP service\" for this VMnet in VMware's Virtual Network Editor, or two DHCP servers will answer.")
				}
			}
		}
	}
	if rt.status == "stopped" {
		return w
	}
	if n.Firewall.Enabled && !rt.enforcing() {
		add("error", "Packet firewall is NOT enforcing ("+rt.fwErr+"). Input rules fall back to Windows Firewall allow-rules; forward rules are not applied.")
	}
	if !n.Firewall.Enabled {
		add("warn", "The firewall is disabled for this network.")
	}
	if rt.uplinkHeld != "" {
		add("warn", "Uplink requested but held closed: "+rt.uplinkHeld+".")
	}
	if rt.uplinkActive && !rt.enforcing() {
		add("error", "Uplink is open WITHOUT packet filtering: every client can reach any outside address.")
	}
	if rt.uplinkActive && rt.enforcing() {
		open := n.Firewall.DefaultForward == "allow"
		for _, r := range n.Firewall.Rules {
			open = open || (r.Enabled && r.Chain == "forward" && r.Action == "allow")
		}
		if !open {
			add("info", "Uplink is on, but no forward rule allows anything yet. Enable a forward rule on the Firewall page.")
		}
	}
	if rt.dhcpErr != "" {
		add("error", "DHCP: "+rt.dhcpErr)
	}
	if rt.dnsErr != "" {
		add("error", "DNS: "+rt.dnsErr)
	}
	return w
}

// State returns a consistent snapshot for the UI.
func (m *Manager) State() *State {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := &State{
		App: AppState{Version: Version, Elevated: m.Elevated, DryRun: m.DryRun, EngineReady: m.engine == "",
			EngineDetail: m.engine, HyperV: m.probe.HyperV, DataDir: m.dataDir, ProbeError: m.probeErr},
		Adapters: m.probe.Adapters,
		Networks: []NetState{},
		Events:   append([]Event{}, m.events...),
	}
	if s.Adapters == nil {
		s.Adapters = []sysnet.Adapter{}
	}
	for _, n := range m.cfg.Networks {
		rt := m.rt(n.ID)
		r := Runtime{Status: rt.status, Error: rt.err, UplinkActive: rt.uplinkActive, UplinkHeld: rt.uplinkHeld}
		r.DHCP = DHCPState{Error: rt.dhcpErr, Bind: rt.dhcpBind, Leases: []dhcp.Lease{}}
		if rt.dhcp != nil {
			r.DHCP.Running = rt.dhcp.Running()
			r.DHCP.Leases = rt.dhcp.Leases()
			r.DHCP.Stats = rt.dhcp.Stats()
		}
		r.DNS = DNSState{Error: rt.dnsErr, Bind: rt.dnsBind, Recent: []dns.Query{}}
		if rt.dns != nil {
			r.DNS.Running = rt.dns.Running()
			r.DNS.Stats, r.DNS.Recent = rt.dns.Stats()
		}
		r.FW = FWState{Error: rt.fwErr, Running: rt.enforcing(), Simulated: rt.simEngine}
		if rt.filter != nil {
			r.FW.Snapshot = rt.filter.Snapshot()
		} else {
			r.FW.Snapshot = fw.Snapshot{Chains: map[string]fw.ChainStats{}, Rules: map[string]fw.Counter{},
				Clients: []fw.Client{}, Log: []fw.Event{}}
		}
		r.Warnings = m.warnings(n, rt)
		s.Networks = append(s.Networks, NetState{Config: n.Clone(), Runtime: r})
	}
	return s
}
