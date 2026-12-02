// Package model holds the persisted configuration and its validation.
package model

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type Config struct {
	Version  int        `json:"version"`
	Networks []*Network `json:"networks"`
}

type Network struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Enabled  bool     `json:"enabled"`
	Adapter  string   `json:"adapter"`
	HostIP   string   `json:"hostIP"`
	Prefix   int      `json:"prefix"`
	ManageIP bool     `json:"manageIP"`
	DHCP     DHCP     `json:"dhcp"`
	DNS      DNS      `json:"dns"`
	Uplink   Uplink   `json:"uplink"`
	Firewall Firewall `json:"firewall"`
	Devices  []Device `json:"devices"`
}

type DHCP struct {
	Enabled      bool     `json:"enabled"`
	PoolStart    string   `json:"poolStart"`
	PoolEnd      string   `json:"poolEnd"`
	LeaseSeconds int      `json:"leaseSeconds"`
	Gateway      string   `json:"gateway"`    // auto | none | <ip>
	DNSServers   []string `json:"dnsServers"` // empty = auto (host when DNS is on)
	Domain       string   `json:"domain"`
	Mode         string   `json:"mode"` // open | known
}

type DNSRecord struct {
	Name string `json:"name"`
	IP   string `json:"ip"`
}

type DNS struct {
	Enabled   bool        `json:"enabled"`
	Forward   string      `json:"forward"` // uplink | always | never
	Upstreams []string    `json:"upstreams"`
	Sinkhole  string      `json:"sinkhole"` // answer unknown names with this IP when not forwarding
	Records   []DNSRecord `json:"records"`
	Blocklist []string    `json:"blocklist"`
}

type Uplink struct {
	Enabled         bool `json:"enabled"`
	AllowUnfiltered bool `json:"allowUnfiltered"`
}

type Firewall struct {
	Enabled        bool   `json:"enabled"`
	DefaultInput   string `json:"defaultInput"`   // allow | drop
	DefaultForward string `json:"defaultForward"` // allow | drop
	DefaultOutput  string `json:"defaultOutput"`  // allow | drop
	StrictLeases   bool   `json:"strictLeases"`
	Rules          []Rule `json:"rules"`
}

type Rule struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Chain   string `json:"chain"`  // input | forward | output
	Action  string `json:"action"` // allow | drop
	Proto   string `json:"proto"`  // any | tcp | udp | tcp+udp | icmp
	Src     string `json:"src"`    // any | net | host | IP | CIDR
	Dst     string `json:"dst"`
	Ports   string `json:"ports"` // destination ports: "80,443,8000-8100"
	Log     bool   `json:"log"`
}

type Device struct {
	MAC     string `json:"mac"`
	Name    string `json:"name"`
	IP      string `json:"ip"` // reserved address, optional
	Blocked bool   `json:"blocked"`
	Note    string `json:"note"`
}

type PortRange struct{ Lo, Hi uint16 }

type AddrSpec struct {
	Any      bool
	Prefixes []netip.Prefix
}

func (a AddrSpec) Contains(ip netip.Addr) bool {
	if a.Any {
		return true
	}
	for _, p := range a.Prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// String renders the spec as a comma-separated CIDR list ("" for any).
func (a AddrSpec) String() string {
	parts := make([]string, len(a.Prefixes))
	for i, p := range a.Prefixes {
		parts[i] = p.String()
	}
	return strings.Join(parts, ",")
}

func NewID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func NewNetwork() *Network {
	return &Network{
		ID: NewID(), Name: "Lab network", HostIP: "10.77.0.1", Prefix: 24, ManageIP: true,
		DHCP: DHCP{Enabled: true, PoolStart: "10.77.0.100", PoolEnd: "10.77.0.200", LeaseSeconds: 3600,
			Gateway: "auto", DNSServers: []string{}, Domain: "lab", Mode: "open"},
		DNS: DNS{Enabled: true, Forward: "uplink", Upstreams: []string{"1.1.1.1", "9.9.9.9"},
			Records: []DNSRecord{}, Blocklist: []string{}},
		Firewall: Firewall{Enabled: true, DefaultInput: "drop", DefaultForward: "drop", DefaultOutput: "allow",
			Rules: []Rule{
				{ID: NewID(), Name: "DNS to host", Enabled: true, Chain: "input", Action: "allow", Proto: "tcp+udp", Src: "net", Dst: "host", Ports: "53"},
				{ID: NewID(), Name: "Ping host", Enabled: true, Chain: "input", Action: "allow", Proto: "icmp", Src: "net", Dst: "host"},
				{ID: NewID(), Name: "Keep clients out of private LANs", Enabled: true, Chain: "forward", Action: "drop", Proto: "any", Src: "net", Dst: "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16"},
				{ID: NewID(), Name: "Web out (HTTP/HTTPS)", Enabled: false, Chain: "forward", Action: "allow", Proto: "tcp", Src: "net", Dst: "any", Ports: "80,443"},
				{ID: NewID(), Name: "DNS out", Enabled: false, Chain: "forward", Action: "allow", Proto: "tcp+udp", Src: "net", Dst: "any", Ports: "53"},
				{ID: NewID(), Name: "All traffic out", Enabled: false, Chain: "forward", Action: "allow", Proto: "any", Src: "net", Dst: "any"},
			}},
		Devices: []Device{},
	}
}

func (n *Network) HostAddr() netip.Addr {
	a, _ := netip.ParseAddr(n.HostIP)
	return a
}

func (n *Network) Subnet() netip.Prefix {
	return netip.PrefixFrom(n.HostAddr(), n.Prefix).Masked()
}

func LastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	v := binary.BigEndian.Uint32(a[:]) | (uint32(1)<<(32-p.Bits()) - 1)
	binary.BigEndian.PutUint32(a[:], v)
	return netip.AddrFrom4(a)
}

func (n *Network) Clone() *Network {
	b, _ := json.Marshal(n)
	c := &Network{}
	_ = json.Unmarshal(b, c)
	return c
}

func NormalizeMAC(s string) (string, error) {
	h := strings.ToLower(strings.NewReplacer(":", "", "-", "", ".", "", " ", "").Replace(s))
	if len(h) != 12 {
		return "", fmt.Errorf("invalid MAC address %q", s)
	}
	if _, err := hex.DecodeString(h); err != nil {
		return "", fmt.Errorf("invalid MAC address %q", s)
	}
	parts := make([]string, 6)
	for i := range parts {
		parts[i] = h[i*2 : i*2+2]
	}
	return strings.Join(parts, ":"), nil
}

func ParsePorts(s string) ([]PortRange, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "any" || s == "*" {
		return nil, nil
	}
	var out []PortRange
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := strconv.ParseUint(strings.TrimSpace(lo), 10, 16)
		if err != nil {
			return nil, fmt.Errorf("invalid port %q", part)
		}
		b := a
		if isRange {
			if b, err = strconv.ParseUint(strings.TrimSpace(hi), 10, 16); err != nil || b < a {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
		}
		out = append(out, PortRange{uint16(a), uint16(b)})
	}
	return out, nil
}

// ParseAddr resolves any | net | host | IP | CIDR, or a comma-separated list
// of those, against a network.
func (n *Network) ParseAddr(s string) (AddrSpec, error) {
	out := AddrSpec{}
	for _, part := range strings.Split(strings.ToLower(s), ",") {
		part = strings.TrimSpace(part)
		switch part {
		case "", "any", "*":
			return AddrSpec{Any: true}, nil
		case "net", "lan":
			out.Prefixes = append(out.Prefixes, n.Subnet())
			continue
		case "host":
			out.Prefixes = append(out.Prefixes, netip.PrefixFrom(n.HostAddr(), 32))
			continue
		}
		if strings.Contains(part, "/") {
			p, err := netip.ParsePrefix(part)
			if err != nil || !p.Addr().Is4() {
				return AddrSpec{}, fmt.Errorf("invalid address %q", part)
			}
			out.Prefixes = append(out.Prefixes, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(part)
		if err != nil || !a.Is4() {
			return AddrSpec{}, fmt.Errorf("invalid address %q (use any, net, host, an IPv4 address or CIDR)", part)
		}
		out.Prefixes = append(out.Prefixes, netip.PrefixFrom(a, 32))
	}
	return out, nil
}

func ip4(s, what string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || !a.Is4() {
		return a, fmt.Errorf("%s: %q is not a valid IPv4 address", what, s)
	}
	return a, nil
}

func oneOf(v, what string, opts ...string) error {
	for _, o := range opts {
		if v == o {
			return nil
		}
	}
	return fmt.Errorf("%s must be one of %s", what, strings.Join(opts, ", "))
}

func cleanList(in []string) []string {
	out := []string{}
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// Validate normalizes the network in place and reports the first problem.
func (n *Network) Validate() error {
	n.Name = strings.TrimSpace(n.Name)
	n.Adapter = strings.TrimSpace(n.Adapter)
	if n.ID == "" {
		n.ID = NewID()
	}
	if n.Name == "" {
		return errors.New("network name is required")
	}
	host, err := ip4(n.HostIP, "host IP")
	if err != nil {
		return err
	}
	n.HostIP = host.String()
	if n.Prefix < 8 || n.Prefix > 30 {
		return errors.New("prefix length must be between 8 and 30")
	}
	sub := n.Subnet()
	if host == sub.Addr() || host == LastAddr(sub) {
		return fmt.Errorf("host IP %s is the network or broadcast address of %s", host, sub)
	}
	if n.Enabled && n.Adapter == "" {
		return errors.New("choose an adapter before starting the network")
	}

	d := &n.DHCP
	if d.LeaseSeconds == 0 {
		d.LeaseSeconds = 3600
	}
	if d.Mode == "" {
		d.Mode = "open"
	}
	if err := oneOf(d.Mode, "DHCP admission mode", "open", "known"); err != nil {
		return err
	}
	d.Gateway = strings.ToLower(strings.TrimSpace(d.Gateway))
	if d.Gateway == "" {
		d.Gateway = "auto"
	}
	if d.Gateway != "auto" && d.Gateway != "none" {
		g, err := ip4(d.Gateway, "DHCP gateway")
		if err != nil {
			return err
		}
		if !sub.Contains(g) {
			return fmt.Errorf("DHCP gateway %s is outside %s", g, sub)
		}
	}
	d.DNSServers = cleanList(d.DNSServers)
	for _, s := range d.DNSServers {
		if _, err := ip4(s, "DHCP DNS server"); err != nil {
			return err
		}
	}
	d.Domain = strings.Trim(strings.ToLower(strings.TrimSpace(d.Domain)), ".")
	if d.Enabled {
		ps, err := ip4(d.PoolStart, "DHCP pool start")
		if err != nil {
			return err
		}
		pe, err := ip4(d.PoolEnd, "DHCP pool end")
		if err != nil {
			return err
		}
		if !sub.Contains(ps) || !sub.Contains(pe) {
			return fmt.Errorf("DHCP pool must be inside %s", sub)
		}
		if pe.Less(ps) {
			return errors.New("DHCP pool end is before pool start")
		}
		if ps == sub.Addr() || pe == LastAddr(sub) {
			return errors.New("DHCP pool must not include the network or broadcast address")
		}
		if d.LeaseSeconds < 60 || d.LeaseSeconds > 30*86400 {
			return errors.New("DHCP lease time must be between 60 seconds and 30 days")
		}
	}

	q := &n.DNS
	if q.Forward == "" {
		q.Forward = "uplink"
	}
	if err := oneOf(q.Forward, "DNS forwarding", "uplink", "always", "never"); err != nil {
		return err
	}
	q.Upstreams = cleanList(q.Upstreams)
	for _, s := range q.Upstreams {
		if _, err := ip4(s, "DNS upstream"); err != nil {
			return err
		}
	}
	q.Sinkhole = strings.TrimSpace(q.Sinkhole)
	if q.Sinkhole != "" {
		if _, err := ip4(q.Sinkhole, "DNS sinkhole"); err != nil {
			return err
		}
	}
	if q.Records == nil {
		q.Records = []DNSRecord{}
	}
	for i := range q.Records {
		r := &q.Records[i]
		r.Name = strings.Trim(strings.ToLower(strings.TrimSpace(r.Name)), ".")
		if r.Name == "" {
			return errors.New("DNS record name is required")
		}
		if _, err := ip4(r.IP, "DNS record "+r.Name); err != nil {
			return err
		}
	}
	bl := []string{}
	for _, s := range cleanList(q.Blocklist) {
		bl = append(bl, strings.Trim(strings.ToLower(s), "."))
	}
	q.Blocklist = bl

	if n.Devices == nil {
		n.Devices = []Device{}
	}
	macs, ips := map[string]bool{}, map[string]bool{}
	for i := range n.Devices {
		dv := &n.Devices[i]
		mac, err := NormalizeMAC(dv.MAC)
		if err != nil {
			return err
		}
		dv.MAC = mac
		if macs[mac] {
			return fmt.Errorf("device %s is listed twice", mac)
		}
		macs[mac] = true
		dv.Name = strings.TrimSpace(dv.Name)
		dv.IP = strings.TrimSpace(dv.IP)
		if dv.IP != "" {
			a, err := ip4(dv.IP, "reserved IP for "+mac)
			if err != nil {
				return err
			}
			if !sub.Contains(a) || a == host || a == sub.Addr() || a == LastAddr(sub) {
				return fmt.Errorf("reserved IP %s for %s is not a usable address in %s", a, mac, sub)
			}
			if ips[a.String()] {
				return fmt.Errorf("IP %s is reserved for more than one device", a)
			}
			ips[a.String()] = true
			dv.IP = a.String()
		}
	}

	f := &n.Firewall
	for _, p := range []*string{&f.DefaultInput, &f.DefaultForward, &f.DefaultOutput} {
		if *p == "" {
			*p = "drop"
		}
		if err := oneOf(*p, "default policy", "allow", "drop"); err != nil {
			return err
		}
	}
	if f.Rules == nil {
		f.Rules = []Rule{}
	}
	for i := range f.Rules {
		r := &f.Rules[i]
		if r.ID == "" {
			r.ID = NewID()
		}
		r.Name = strings.TrimSpace(r.Name)
		if r.Name == "" {
			r.Name = "Rule " + strconv.Itoa(i+1)
		}
		w := "rule \"" + r.Name + "\""
		if err := oneOf(r.Chain, w+" chain", "input", "forward", "output"); err != nil {
			return err
		}
		if err := oneOf(r.Action, w+" action", "allow", "drop"); err != nil {
			return err
		}
		if r.Proto == "" {
			r.Proto = "any"
		}
		if err := oneOf(r.Proto, w+" protocol", "any", "tcp", "udp", "tcp+udp", "icmp"); err != nil {
			return err
		}
		if _, err := n.ParseAddr(r.Src); err != nil {
			return fmt.Errorf("%s source: %w", w, err)
		}
		if _, err := n.ParseAddr(r.Dst); err != nil {
			return fmt.Errorf("%s destination: %w", w, err)
		}
		pr, err := ParsePorts(r.Ports)
		if err != nil {
			return fmt.Errorf("%s: %w", w, err)
		}
		if len(pr) > 0 && r.Proto == "icmp" {
			return fmt.Errorf("%s: ICMP rules cannot have ports", w)
		}
		r.Ports = strings.ReplaceAll(strings.TrimSpace(r.Ports), " ", "")
	}
	return nil
}

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &Config{Version: 1, Networks: []*Network{NewNetwork()}}, nil
	}
	if err != nil {
		return nil, err
	}
	c := &Config{}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, n := range c.Networks {
		if err := n.Validate(); err != nil {
			// Keep a broken network editable instead of refusing to start.
			n.Enabled = false
		}
	}
	return c, nil
}

func Save(path string, c *Config) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
