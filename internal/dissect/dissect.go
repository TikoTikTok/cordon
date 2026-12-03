// Package dissect decodes a raw IPv4 packet into protocol layers with named
// fields and the byte range each field covers, like a packet analyzer.
package dissect

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
)

// Field is one decoded value. Off and Len locate it in the raw packet.
type Field struct {
	Name  string  `json:"n"`
	Value string  `json:"v,omitempty"`
	Off   int     `json:"o"`
	Len   int     `json:"l"`
	Kids  []Field `json:"c,omitempty"`
}

type Layer struct {
	Name    string  `json:"name"`
	Summary string  `json:"sum"`
	Off     int     `json:"o"`
	Len     int     `json:"l"`
	Fields  []Field `json:"fields"`
}

type Result struct {
	Layers []Layer `json:"layers"`
	Proto  string  `json:"proto"` // highest protocol recognised, e.g. "HTTP", "TLS", "DNS"
	Info   string  `json:"info"`  // one-line summary
	// PayloadOff/PayloadLen locate the transport payload (0/0 when none).
	PayloadOff int `json:"payloadOff"`
	PayloadLen int `json:"payloadLen"`
}

// pkt is the decoding state for one packet.
type pkt struct {
	b   []byte
	res Result
}

func (p *pkt) layer(name string, off, n int) *Layer {
	p.res.Layers = append(p.res.Layers, Layer{Name: name, Off: off, Len: n})
	p.res.Proto = name
	return &p.res.Layers[len(p.res.Layers)-1]
}

func f(name, value string, off, n int, kids ...Field) Field {
	return Field{Name: name, Value: value, Off: off, Len: n, Kids: kids}
}

func u16(b []byte, o int) int    { return int(binary.BigEndian.Uint16(b[o:])) }
func u32(b []byte, o int) uint32 { return binary.BigEndian.Uint32(b[o:]) }

// Dissect decodes raw (an IPv4 packet). It never panics: malformed input
// ends the decoding with a "Malformed" layer.
func Dissect(raw []byte) (res Result) {
	p := &pkt{b: raw}
	defer func() {
		if r := recover(); r != nil {
			p.res.Layers = append(p.res.Layers, Layer{Name: "Malformed", Summary: fmt.Sprint(r)})
			if p.res.Info == "" {
				p.res.Info = "malformed packet"
			}
		}
		res = p.res
	}()
	p.ipv4(0, len(raw))
	return
}

var ipProtos = map[int]string{1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 41: "IPv6", 47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6", 89: "OSPF", 132: "SCTP"}

func protoLabel(n int) string {
	if s, ok := ipProtos[n]; ok {
		return fmt.Sprintf("%s (%d)", s, n)
	}
	return fmt.Sprint(n)
}

func (p *pkt) ipv4(base, end int) {
	b := p.b
	if end-base < 20 || b[base]>>4 != 4 {
		l := p.layer("Data", base, end-base)
		l.Summary = fmt.Sprintf("%d bytes, not IPv4", end-base)
		p.res.Info = l.Summary
		return
	}
	ihl := int(b[base]&0x0F) * 4
	total := u16(b, base+2)
	if total > end-base || total < ihl {
		total = end - base
	}
	if ihl < 20 || ihl > total {
		panic("bad IPv4 header length")
	}
	proto := int(b[base+9])
	src, dst := netip.AddrFrom4([4]byte(b[base+12:base+16])), netip.AddrFrom4([4]byte(b[base+16:base+20]))
	fl := u16(b, base+6)
	frag := (fl & 0x1FFF) * 8
	l := p.layer("IPv4", base, ihl)
	l.Summary = fmt.Sprintf("%s → %s, %s, TTL %d", src, dst, ipProtos[proto], b[base+8])
	tos := b[base+1]
	l.Fields = []Field{
		f("Version", "4", base, 1),
		f("Header length", fmt.Sprintf("%d bytes", ihl), base, 1),
		f("Differentiated services", fmt.Sprintf("0x%02x (DSCP %d, ECN %d)", tos, tos>>2, tos&3), base+1, 1),
		f("Total length", fmt.Sprint(total), base+2, 2),
		f("Identification", fmt.Sprintf("0x%04x (%d)", u16(b, base+4), u16(b, base+4)), base+4, 2),
		f("Flags", fmt.Sprintf("0x%x", fl>>13), base+6, 2,
			f("Don't fragment", yes(fl&0x4000 != 0), base+6, 1),
			f("More fragments", yes(fl&0x2000 != 0), base+6, 1)),
		f("Fragment offset", fmt.Sprint(frag), base+6, 2),
		f("Time to live", fmt.Sprint(b[base+8]), base+8, 1),
		f("Protocol", protoLabel(proto), base+9, 1),
		f("Header checksum", fmt.Sprintf("0x%04x", u16(b, base+10)), base+10, 2),
		f("Source address", src.String(), base+12, 4),
		f("Destination address", dst.String(), base+16, 4),
	}
	if ihl > 20 {
		l.Fields = append(l.Fields, f("Options", fmt.Sprintf("%d bytes", ihl-20), base+20, ihl-20))
	}
	body, bend := base+ihl, base+total
	if frag != 0 {
		d := p.layer("Fragment", body, bend-body)
		d.Summary = fmt.Sprintf("fragment at offset %d, %d bytes", frag, bend-body)
		p.res.Info = fmt.Sprintf("IP fragment (offset %d) %s → %s", frag, src, dst)
		return
	}
	switch proto {
	case 6:
		p.tcp(body, bend)
	case 17:
		p.udp(body, bend)
	case 1:
		p.icmp(body, bend)
	case 2:
		p.igmp(body, bend)
	default:
		d := p.layer(ipProtos[proto], body, bend-body)
		if d.Name == "" {
			d.Name = fmt.Sprintf("IP protocol %d", proto)
		}
		d.Summary = fmt.Sprintf("%d bytes", bend-body)
		p.res.Info = fmt.Sprintf("%s %s → %s", d.Name, src, dst)
	}
}

func yes(v bool) string {
	if v {
		return "Set"
	}
	return "Not set"
}

var tcpFlagNames = []struct {
	bit  int
	name string
	abbr string
}{{0x100, "Nonce", "NS"}, {0x80, "Congestion window reduced", "CWR"}, {0x40, "ECN-Echo", "ECE"}, {0x20, "Urgent", "URG"},
	{0x10, "Acknowledgment", "ACK"}, {0x08, "Push", "PSH"}, {0x04, "Reset", "RST"}, {0x02, "Syn", "SYN"}, {0x01, "Fin", "FIN"}}

// TCPFlags renders TCP flags like "SYN, ACK".
func TCPFlags(fl int) string {
	var s []string
	for _, x := range []struct {
		bit  int
		abbr string
	}{{0x02, "SYN"}, {0x01, "FIN"}, {0x04, "RST"}, {0x08, "PSH"}, {0x10, "ACK"}, {0x20, "URG"}, {0x40, "ECE"}, {0x80, "CWR"}} {
		if fl&x.bit != 0 {
			s = append(s, x.abbr)
		}
	}
	return strings.Join(s, ", ")
}

func (p *pkt) tcp(base, end int) {
	b := p.b
	if end-base < 20 {
		panic("truncated TCP header")
	}
	sp, dp := u16(b, base), u16(b, base+2)
	hl := int(b[base+12]>>4) * 4
	if hl < 20 || base+hl > end {
		panic("bad TCP header length")
	}
	fl := int(b[base+13]) | int(b[base+12]&1)<<8
	seq, ack := u32(b, base+4), u32(b, base+8)
	win := u16(b, base+14)
	plen := end - base - hl
	l := p.layer("TCP", base, hl)
	l.Summary = fmt.Sprintf("%d → %d [%s] Len=%d", sp, dp, TCPFlags(fl), plen)
	var flags []Field
	for _, x := range tcpFlagNames {
		flags = append(flags, f(x.name+" ("+x.abbr+")", yes(fl&x.bit != 0), base+12, 2))
	}
	l.Fields = []Field{
		f("Source port", portLabel(sp), base, 2),
		f("Destination port", portLabel(dp), base+2, 2),
		f("Sequence number", fmt.Sprint(seq), base+4, 4),
		f("Acknowledgment number", fmt.Sprint(ack), base+8, 4),
		f("Header length", fmt.Sprintf("%d bytes", hl), base+12, 1),
		f("Flags", fmt.Sprintf("0x%03x (%s)", fl, TCPFlags(fl)), base+12, 2, flags...),
		f("Window", fmt.Sprint(win), base+14, 2),
		f("Checksum", fmt.Sprintf("0x%04x", u16(b, base+16)), base+16, 2),
		f("Urgent pointer", fmt.Sprint(u16(b, base+18)), base+18, 2),
	}
	if hl > 20 {
		l.Fields = append(l.Fields, f("Options", fmt.Sprintf("%d bytes", hl-20), base+20, hl-20, tcpOptions(b, base+20, base+hl)...))
	}
	if plen > 0 {
		l.Fields = append(l.Fields, f("Payload", fmt.Sprintf("%d bytes", plen), base+hl, plen))
	}
	p.res.Info = fmt.Sprintf("%d → %d [%s] Seq=%d Ack=%d Win=%d Len=%d", sp, dp, TCPFlags(fl), seq, ack, win, plen)
	if plen == 0 {
		return
	}
	p.res.PayloadOff, p.res.PayloadLen = base+hl, plen
	p.tcpApp(base+hl, end, sp, dp)
}

func tcpOptions(b []byte, o, end int) []Field {
	var out []Field
	for o < end {
		kind := int(b[o])
		if kind == 0 {
			out = append(out, f("End of option list", "", o, 1))
			break
		}
		if kind == 1 {
			out = append(out, f("No-operation", "", o, 1))
			o++
			continue
		}
		if o+1 >= end || int(b[o+1]) < 2 || o+int(b[o+1]) > end {
			out = append(out, f("Malformed option", "", o, end-o))
			break
		}
		n := int(b[o+1])
		switch {
		case kind == 2 && n == 4:
			out = append(out, f("Maximum segment size", fmt.Sprint(u16(b, o+2)), o, n))
		case kind == 3 && n == 3:
			out = append(out, f("Window scale", fmt.Sprintf("%d (×%d)", b[o+2], 1<<b[o+2]), o, n))
		case kind == 4:
			out = append(out, f("SACK permitted", "", o, n))
		case kind == 5:
			var blocks []string
			for i := o + 2; i+8 <= o+n; i += 8 {
				blocks = append(blocks, fmt.Sprintf("%d-%d", u32(b, i), u32(b, i+4)))
			}
			out = append(out, f("SACK", strings.Join(blocks, " "), o, n))
		case kind == 8 && n == 10:
			out = append(out, f("Timestamps", fmt.Sprintf("TSval %d, TSecr %d", u32(b, o+2), u32(b, o+6)), o, n))
		default:
			out = append(out, f(fmt.Sprintf("Option %d", kind), fmt.Sprintf("%d bytes", n), o, n))
		}
		o += n
	}
	return out
}

func (p *pkt) udp(base, end int) {
	b := p.b
	if end-base < 8 {
		panic("truncated UDP header")
	}
	sp, dp, ln := u16(b, base), u16(b, base+2), u16(b, base+4)
	if ln >= 8 && base+ln < end {
		end = base + ln
	}
	plen := end - base - 8
	l := p.layer("UDP", base, 8)
	l.Summary = fmt.Sprintf("%d → %d Len=%d", sp, dp, plen)
	l.Fields = []Field{
		f("Source port", portLabel(sp), base, 2),
		f("Destination port", portLabel(dp), base+2, 2),
		f("Length", fmt.Sprint(ln), base+4, 2),
		f("Checksum", fmt.Sprintf("0x%04x", u16(b, base+6)), base+6, 2),
	}
	if plen > 0 {
		l.Fields = append(l.Fields, f("Payload", fmt.Sprintf("%d bytes", plen), base+8, plen))
	}
	p.res.Info = fmt.Sprintf("%d → %d Len=%d", sp, dp, plen)
	if plen <= 0 {
		return
	}
	p.res.PayloadOff, p.res.PayloadLen = base+8, plen
	p.udpApp(base+8, end, sp, dp)
}

var icmpTypes = map[int]string{0: "Echo (ping) reply", 3: "Destination unreachable", 4: "Source quench", 5: "Redirect", 8: "Echo (ping) request",
	9: "Router advertisement", 10: "Router solicitation", 11: "Time exceeded", 12: "Parameter problem", 13: "Timestamp request", 14: "Timestamp reply"}
var unreachCodes = map[int]string{0: "network unreachable", 1: "host unreachable", 2: "protocol unreachable", 3: "port unreachable",
	4: "fragmentation needed", 5: "source route failed", 9: "network administratively prohibited", 10: "host administratively prohibited", 13: "communication administratively prohibited"}

func (p *pkt) icmp(base, end int) {
	b := p.b
	if end-base < 4 {
		panic("truncated ICMP header")
	}
	t, c := int(b[base]), int(b[base+1])
	name := icmpTypes[t]
	if name == "" {
		name = fmt.Sprintf("Type %d", t)
	}
	code := fmt.Sprint(c)
	if t == 3 && unreachCodes[c] != "" {
		code = fmt.Sprintf("%d (%s)", c, unreachCodes[c])
	} else if t == 11 {
		code = fmt.Sprintf("%d (%s)", c, map[int]string{0: "TTL exceeded in transit", 1: "fragment reassembly time exceeded"}[c])
	}
	l := p.layer("ICMP", base, end-base)
	l.Summary = name
	l.Fields = []Field{f("Type", fmt.Sprintf("%d (%s)", t, name), base, 1), f("Code", code, base+1, 1), f("Checksum", fmt.Sprintf("0x%04x", u16(b, base+2)), base+2, 2)}
	p.res.Info = name
	switch {
	case (t == 0 || t == 8 || t == 13 || t == 14) && end-base >= 8:
		id, seq := u16(b, base+4), u16(b, base+6)
		l.Fields = append(l.Fields, f("Identifier", fmt.Sprintf("0x%04x (%d)", id, id), base+4, 2), f("Sequence number", fmt.Sprint(seq), base+6, 2))
		if end-base > 8 {
			l.Fields = append(l.Fields, f("Data", fmt.Sprintf("%d bytes", end-base-8), base+8, end-base-8))
			p.res.PayloadOff, p.res.PayloadLen = base+8, end-base-8
		}
		p.res.Info = fmt.Sprintf("%s id=0x%04x seq=%d", name, id, seq)
	case (t == 3 || t == 11 || t == 12 || t == 5) && end-base >= 28:
		if t == 3 && c == 4 {
			l.Fields = append(l.Fields, f("Next-hop MTU", fmt.Sprint(u16(b, base+6)), base+6, 2))
		}
		if t == 3 && unreachCodes[c] != "" {
			p.res.Info = "Destination unreachable (" + unreachCodes[c] + ")"
		}
		info, inner := p.res.Info, len(p.res.Layers)
		p.ipv4(base+8, end)
		for i := inner; i < len(p.res.Layers); i++ {
			p.res.Layers[i].Name = "Original " + p.res.Layers[i].Name
		}
		p.res.Info, p.res.Proto = info, "ICMP"
		p.res.PayloadOff, p.res.PayloadLen = 0, 0
	}
}

func (p *pkt) igmp(base, end int) {
	b := p.b
	if end-base < 8 {
		panic("truncated IGMP")
	}
	t := int(b[base])
	name := map[int]string{0x11: "Membership query", 0x12: "IGMPv1 membership report", 0x16: "IGMPv2 membership report", 0x17: "Leave group", 0x22: "IGMPv3 membership report"}[t]
	if name == "" {
		name = fmt.Sprintf("Type 0x%02x", t)
	}
	l := p.layer("IGMP", base, end-base)
	l.Summary = name
	l.Fields = []Field{f("Type", name, base, 1), f("Checksum", fmt.Sprintf("0x%04x", u16(b, base+2)), base+2, 2)}
	if t != 0x22 {
		g := netip.AddrFrom4([4]byte(b[base+4 : base+8]))
		l.Fields = append(l.Fields, f("Group address", g.String(), base+4, 4))
		name += " " + g.String()
	}
	p.res.Info = name
}

var ports = map[int]string{20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 67: "dhcp server", 68: "dhcp client",
	80: "http", 88: "kerberos", 110: "pop3", 123: "ntp", 135: "msrpc", 137: "netbios-ns", 138: "netbios-dgm", 139: "netbios-ssn",
	143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps", 514: "syslog", 587: "submission", 636: "ldaps",
	853: "dns-over-tls", 993: "imaps", 995: "pop3s", 1433: "mssql", 1883: "mqtt", 1900: "ssdp", 3306: "mysql", 3389: "rdp",
	5353: "mdns", 5355: "llmnr", 5432: "postgresql", 5900: "vnc", 5985: "winrm", 6379: "redis", 8080: "http-alt", 8443: "https-alt"}

func portLabel(p int) string {
	if s, ok := ports[p]; ok {
		return fmt.Sprintf("%d (%s)", p, s)
	}
	return fmt.Sprint(p)
}

func either(sp, dp int, ps ...int) bool {
	for _, x := range ps {
		if sp == x || dp == x {
			return true
		}
	}
	return false
}

func (p *pkt) udpApp(o, end, sp, dp int) {
	b := p.b
	switch {
	case either(sp, dp, 53, 5353, 5355):
		p.dns(o, end, false, map[bool]string{true: "mDNS", false: "DNS"}[either(sp, dp, 5353)])
		if either(sp, dp, 5355) {
			p.res.Proto, p.res.Layers[len(p.res.Layers)-1].Name = "LLMNR", "LLMNR"
		}
	case either(sp, dp, 67, 68):
		p.dhcp(o, end)
	case either(sp, dp, 123) && end-o >= 48:
		p.ntp(o, end)
	case either(sp, dp, 1900) || looksHTTP(b[o:end]):
		p.httpHead(o, end, "SSDP")
	case either(sp, dp, 443) && end-o >= 1:
		p.quic(o, end)
	default:
		p.data(o, end)
	}
}

func (p *pkt) tcpApp(o, end, sp, dp int) {
	b := p.b
	pl := b[o:end]
	switch {
	case either(sp, dp, 53) && len(pl) > 14:
		p.dns(o, end, true, "DNS")
	case isTLS(pl):
		p.tls(o, end)
	case looksHTTP(pl):
		p.httpHead(o, end, "HTTP")
	case len(pl) > 4 && string(pl[:4]) == "SSH-":
		line := firstLine(pl)
		l := p.layer("SSH", o, end-o)
		l.Summary = line
		l.Fields = []Field{f("Protocol banner", line, o, len(line))}
		p.res.Info = line
	case len(pl) >= 24 && string(pl[:24]) == "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n":
		l := p.layer("HTTP/2", o, end-o)
		l.Summary = "connection preface"
		l.Fields = []Field{f("Connection preface", "PRI * HTTP/2.0", o, 24)}
		p.res.Info = "HTTP/2 connection preface"
	default:
		p.data(o, end)
		if either(sp, dp, 443, 8443, 993, 995, 465, 636, 853) {
			p.res.Info = fmt.Sprintf("%d → %d continuation of encrypted data, %d bytes", sp, dp, end-o)
		}
	}
}

func (p *pkt) data(o, end int) {
	l := p.layer("Data", o, end-o)
	l.Summary = fmt.Sprintf("%d bytes", end-o)
	l.Fields = []Field{f("Data", preview(p.b[o:end]), o, end-o)}
	p.res.Proto = p.res.Layers[len(p.res.Layers)-2].Name
}

func firstLine(b []byte) string {
	if i := strings.IndexAny(string(b[:min(len(b), 512)]), "\r\n"); i >= 0 {
		return string(b[:i])
	}
	return string(b[:min(len(b), 120)])
}

// preview renders up to 48 bytes as text with dots for unprintable bytes.
func preview(b []byte) string {
	n := min(len(b), 48)
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		if b[i] >= 32 && b[i] < 127 {
			out[i] = b[i]
		} else {
			out[i] = '.'
		}
	}
	s := string(out)
	if len(b) > n {
		s += "…"
	}
	return s
}
