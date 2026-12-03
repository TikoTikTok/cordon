package dissect

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

/* ---------- DNS ---------- */

var dnsTypes = map[int]string{1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 13: "HINFO", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
	35: "NAPTR", 41: "OPT", 43: "DS", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 255: "ANY", 257: "CAA"}
var rcodes = map[int]string{0: "No error", 1: "Format error", 2: "Server failure", 3: "No such name", 4: "Not implemented", 5: "Refused"}

func dnsType(t int) string {
	if s, ok := dnsTypes[t]; ok {
		return s
	}
	return fmt.Sprintf("TYPE%d", t)
}

// dnsName reads a possibly compressed name at o inside msg (msg starts at
// base in the packet). It returns the name and the offset after it.
func dnsName(msg []byte, o int) (string, int) {
	var labels []string
	next, jumps := -1, 0
	for {
		if o >= len(msg) {
			panic("truncated DNS name")
		}
		l := int(msg[o])
		switch {
		case l == 0:
			if next < 0 {
				next = o + 1
			}
			if len(labels) == 0 {
				return "<Root>", next
			}
			return strings.Join(labels, "."), next
		case l&0xC0 == 0xC0:
			if o+1 >= len(msg) || jumps > 20 {
				panic("bad DNS compression pointer")
			}
			if next < 0 {
				next = o + 2
			}
			o = (l&0x3F)<<8 | int(msg[o+1])
			jumps++
		default:
			if o+1+l > len(msg) {
				panic("truncated DNS label")
			}
			labels = append(labels, string(msg[o+1:o+1+l]))
			o += 1 + l
		}
	}
}

func (p *pkt) dns(o, end int, tcp bool, name string) {
	if tcp {
		o += 2
	}
	if end-o < 12 {
		p.data(o, end)
		return
	}
	msg := p.b[o:end]
	id, fl := u16(msg, 0), u16(msg, 2)
	qd, an, ns, ar := u16(msg, 4), u16(msg, 6), u16(msg, 8), u16(msg, 10)
	resp := fl&0x8000 != 0
	l := p.layer(name, o, end-o)
	kind := "query"
	if resp {
		kind = "query response"
	}
	l.Fields = []Field{
		f("Transaction ID", fmt.Sprintf("0x%04x", id), o, 2),
		f("Flags", fmt.Sprintf("0x%04x", fl), o+2, 2,
			f("Response", yes(resp), o+2, 1),
			f("Opcode", fmt.Sprint((fl>>11)&0xF), o+2, 1),
			f("Authoritative", yes(fl&0x400 != 0), o+2, 1),
			f("Truncated", yes(fl&0x200 != 0), o+2, 1),
			f("Recursion desired", yes(fl&0x100 != 0), o+2, 1),
			f("Recursion available", yes(fl&0x80 != 0), o+3, 1),
			f("Reply code", fmt.Sprintf("%d (%s)", fl&0xF, rcodes[fl&0xF]), o+3, 1)),
		f("Questions", fmt.Sprint(qd), o+4, 2), f("Answer records", fmt.Sprint(an), o+6, 2),
		f("Authority records", fmt.Sprint(ns), o+8, 2), f("Additional records", fmt.Sprint(ar), o+10, 2),
	}
	pos := 12
	var qs, ans []string
	var qf []Field
	for i := 0; i < qd && i < 32; i++ {
		start := pos
		n, np := dnsName(msg, pos)
		if np+4 > len(msg) {
			panic("truncated DNS question")
		}
		t := u16(msg, np)
		qf = append(qf, f(n, fmt.Sprintf("type %s, class %d", dnsType(t), u16(msg, np+2)&0x7FFF), o+start, np+4-start,
			f("Name", n, o+start, np-start), f("Type", dnsType(t), o+np, 2), f("Class", fmt.Sprint(u16(msg, np+2)&0x7FFF), o+np+2, 2)))
		qs = append(qs, dnsType(t)+" "+n)
		pos = np + 4
	}
	if len(qf) > 0 {
		l.Fields = append(l.Fields, f("Queries", "", qf[0].Off, pos+o-qf[0].Off, qf...))
	}
	for _, sec := range []struct {
		name string
		n    int
	}{{"Answers", an}, {"Authoritative nameservers", ns}, {"Additional records", ar}} {
		var rf []Field
		secStart := pos
		for i := 0; i < sec.n && i < 64 && pos < len(msg); i++ {
			start := pos
			n, np := dnsName(msg, pos)
			if np+10 > len(msg) {
				panic("truncated DNS record")
			}
			t, ttl, rdl := u16(msg, np), u32(msg, np+4), u16(msg, np+8)
			rd := np + 10
			if rd+rdl > len(msg) {
				panic("truncated DNS record data")
			}
			val := dnsRData(msg, t, rd, rdl)
			rf = append(rf, f(n, fmt.Sprintf("%s %s", dnsType(t), val), o+start, rd+rdl-start,
				f("Name", n, o+start, np-start), f("Type", dnsType(t), o+np, 2), f("Class", fmt.Sprint(u16(msg, np+2)&0x7FFF), o+np+2, 2),
				f("Time to live", fmt.Sprint(time.Duration(ttl)*time.Second), o+np+4, 4), f("Data length", fmt.Sprint(rdl), o+np+8, 2),
				f("Data", val, o+rd, rdl)))
			if sec.name == "Answers" {
				ans = append(ans, dnsType(t)+" "+val)
			}
			pos = rd + rdl
		}
		if len(rf) > 0 {
			l.Fields = append(l.Fields, f(sec.name, "", o+secStart, pos-secStart, rf...))
		}
	}
	info := fmt.Sprintf("Standard %s 0x%04x %s", kind, id, strings.Join(qs, ", "))
	if resp && fl&0xF != 0 {
		info += " — " + rcodes[fl&0xF]
	}
	if len(ans) > 0 {
		if len(ans) > 4 {
			ans = append(ans[:4], "…")
		}
		info += " → " + strings.Join(ans, ", ")
	}
	l.Summary = info
	p.res.Info = info
}

func dnsRData(msg []byte, t, o, n int) string {
	d := msg[o : o+n]
	switch {
	case t == 1 && n == 4:
		return netip.AddrFrom4([4]byte(d)).String()
	case t == 28 && n == 16:
		return netip.AddrFrom16([16]byte(d)).String()
	case t == 2 || t == 5 || t == 12:
		s, _ := dnsName(msg, o)
		return s
	case t == 15 && n > 2:
		s, _ := dnsName(msg, o+2)
		return fmt.Sprintf("%d %s", u16(d, 0), s)
	case t == 33 && n > 6:
		s, _ := dnsName(msg, o+6)
		return fmt.Sprintf("%s:%d (priority %d, weight %d)", s, u16(d, 4), u16(d, 0), u16(d, 2))
	case t == 16:
		var parts []string
		for i := 0; i < len(d); {
			l := int(d[i])
			if i+1+l > len(d) {
				break
			}
			parts = append(parts, fmt.Sprintf("%q", d[i+1:i+1+l]))
			i += 1 + l
		}
		return strings.Join(parts, " ")
	case t == 6:
		m, np := dnsName(msg, o)
		r, _ := dnsName(msg, np)
		return m + " " + r
	case (t == 64 || t == 65) && n >= 3:
		s, _ := dnsName(msg, o+2)
		return fmt.Sprintf("priority %d target %s", u16(d, 0), s)
	}
	return fmt.Sprintf("%d bytes", n)
}

/* ---------- DHCP ---------- */

var dhcpMsg = map[int]string{1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "ACK", 6: "NAK", 7: "Release", 8: "Inform"}
var dhcpOpts = map[int]string{1: "Subnet mask", 3: "Router", 6: "Domain name server", 12: "Host name", 15: "Domain name", 28: "Broadcast address",
	42: "NTP servers", 43: "Vendor specific", 50: "Requested IP address", 51: "Lease time", 53: "DHCP message type", 54: "Server identifier",
	55: "Parameter request list", 57: "Maximum message size", 58: "Renewal time", 59: "Rebinding time", 60: "Vendor class identifier",
	61: "Client identifier", 81: "Client FQDN", 119: "Domain search", 121: "Classless static route", 252: "Proxy auto-discovery"}

func (p *pkt) dhcp(o, end int) {
	b := p.b
	if end-o < 240 {
		p.data(o, end)
		return
	}
	l := p.layer("DHCP", o, end-o)
	ip := func(at int) string { return netip.AddrFrom4([4]byte(b[at : at+4])).String() }
	hl := int(b[o+2])
	if hl > 16 {
		hl = 16
	}
	mac := make([]string, hl)
	for i := range mac {
		mac[i] = fmt.Sprintf("%02x", b[o+28+i])
	}
	xid := u32(b, o+4)
	l.Fields = []Field{
		f("Message type", map[byte]string{1: "Boot request (1)", 2: "Boot reply (2)"}[b[o]], o, 1),
		f("Hardware type", fmt.Sprint(b[o+1]), o+1, 1), f("Hardware address length", fmt.Sprint(b[o+2]), o+2, 1), f("Hops", fmt.Sprint(b[o+3]), o+3, 1),
		f("Transaction ID", fmt.Sprintf("0x%08x", xid), o+4, 4), f("Seconds elapsed", fmt.Sprint(u16(b, o+8)), o+8, 2),
		f("Flags", fmt.Sprintf("0x%04x (%s)", u16(b, o+10), map[bool]string{true: "broadcast", false: "unicast"}[u16(b, o+10)&0x8000 != 0]), o+10, 2),
		f("Client IP address", ip(o+12), o+12, 4), f("Your (client) IP address", ip(o+16), o+16, 4),
		f("Next server IP address", ip(o+20), o+20, 4), f("Relay agent IP address", ip(o+24), o+24, 4),
		f("Client MAC address", strings.Join(mac, ":"), o+28, 16),
	}
	if s := cstr(b[o+44 : o+108]); s != "" {
		l.Fields = append(l.Fields, f("Server host name", s, o+44, 64))
	}
	if s := cstr(b[o+108 : o+236]); s != "" {
		l.Fields = append(l.Fields, f("Boot file name", s, o+108, 128))
	}
	l.Fields = append(l.Fields, f("Magic cookie", fmt.Sprintf("0x%08x", u32(b, o+236)), o+236, 4))
	var opts []Field
	mt, host := "", ""
	for q := o + 240; q < end; {
		code := int(b[q])
		if code == 0 {
			q++
			continue
		}
		if code == 255 {
			opts = append(opts, f("End", "", q, 1))
			break
		}
		if q+1 >= end || q+2+int(b[q+1]) > end {
			break
		}
		n := int(b[q+1])
		d := b[q+2 : q+2+n]
		name := dhcpOpts[code]
		if name == "" {
			name = fmt.Sprintf("Option %d", code)
		}
		val := fmt.Sprintf("%d bytes", n)
		switch code {
		case 53:
			if n == 1 {
				mt = dhcpMsg[int(d[0])]
				val = mt
			}
		case 1, 3, 6, 28, 42, 50, 54:
			var ips []string
			for i := 0; i+4 <= n; i += 4 {
				ips = append(ips, netip.AddrFrom4([4]byte(d[i:i+4])).String())
			}
			val = strings.Join(ips, ", ")
		case 12, 15, 60:
			val = string(d)
			if code == 12 {
				host = val
			}
		case 51, 58, 59:
			if n == 4 {
				val = (time.Duration(u32(d, 0)) * time.Second).String()
			}
		case 55:
			var ps []string
			for _, x := range d {
				if s := dhcpOpts[int(x)]; s != "" {
					ps = append(ps, s)
				} else {
					ps = append(ps, fmt.Sprint(x))
				}
			}
			val = strings.Join(ps, ", ")
		case 61:
			if n > 1 {
				h := make([]string, n-1)
				for i := range h {
					h[i] = fmt.Sprintf("%02x", d[i+1])
				}
				val = strings.Join(h, ":")
			}
		}
		opts = append(opts, f(fmt.Sprintf("(%d) %s", code, name), val, q, 2+n))
		q += 2 + n
	}
	l.Fields = append(l.Fields, f("Options", "", o+240, end-o-240, opts...))
	info := "DHCP " + mt
	if mt == "" {
		info = "BOOTP"
	}
	info += fmt.Sprintf(" - Transaction ID 0x%08x", xid)
	if host != "" {
		info += " (" + host + ")"
	}
	if y := ip(o + 16); y != "0.0.0.0" {
		info += " → " + y
	}
	l.Summary, p.res.Info = info, info
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

/* ---------- NTP ---------- */

func (p *pkt) ntp(o, end int) {
	b := p.b
	l := p.layer("NTP", o, end-o)
	mode := int(b[o] & 7)
	modes := map[int]string{1: "symmetric active", 2: "symmetric passive", 3: "client", 4: "server", 5: "broadcast"}
	ts := func(at int) string {
		s := u32(b, at)
		if s == 0 {
			return "not set"
		}
		return time.Unix(int64(s)-2208988800, int64(float64(u32(b, at+4))/4294967296*1e9)).UTC().Format("2006-01-02 15:04:05.000 UTC")
	}
	l.Fields = []Field{
		f("Leap indicator", fmt.Sprint(b[o]>>6), o, 1), f("Version", fmt.Sprint((b[o]>>3)&7), o, 1), f("Mode", modes[mode], o, 1),
		f("Stratum", fmt.Sprint(b[o+1]), o+1, 1), f("Poll interval", fmt.Sprintf("%d s", 1<<min(b[o+2], 30)), o+2, 1),
		f("Reference ID", fmt.Sprintf("0x%08x", u32(b, o+12)), o+12, 4),
		f("Reference time", ts(o+16), o+16, 8), f("Origin time", ts(o+24), o+24, 8),
		f("Receive time", ts(o+32), o+32, 8), f("Transmit time", ts(o+40), o+40, 8),
	}
	l.Summary = "NTP " + modes[mode]
	p.res.Info = l.Summary
}

/* ---------- QUIC ---------- */

func (p *pkt) quic(o, end int) {
	b := p.b
	l := p.layer("QUIC", o, end-o)
	if b[o]&0x80 == 0 {
		l.Summary = "protected payload (short header)"
		l.Fields = []Field{f("Header form", "short", o, 1), f("Protected payload", fmt.Sprintf("%d bytes", end-o-1), o+1, end-o-1)}
		p.res.Info = "QUIC protected payload, " + fmt.Sprint(end-o) + " bytes"
		return
	}
	if end-o < 7 {
		panic("truncated QUIC header")
	}
	ver := u32(b, o+1)
	types := []string{"Initial", "0-RTT", "Handshake", "Retry"}
	kind := types[(b[o]>>4)&3]
	if ver == 0 {
		kind = "Version negotiation"
	} else if ver == 0x6b3343cf { // QUIC v2 renumbers the types
		kind = []string{"Retry", "Initial", "0-RTT", "Handshake"}[(b[o]>>4)&3]
	}
	dl := int(b[o+5])
	if o+6+dl >= end {
		panic("truncated QUIC connection ID")
	}
	sl := int(b[o+6+dl])
	if o+7+dl+sl > end {
		panic("truncated QUIC connection ID")
	}
	l.Fields = []Field{f("Header form", "long", o, 1), f("Packet type", kind, o, 1), f("Version", fmt.Sprintf("0x%08x", ver), o+1, 4),
		f("Destination connection ID", fmt.Sprintf("%x", b[o+6:o+6+dl]), o+6, dl), f("Source connection ID", fmt.Sprintf("%x", b[o+7+dl:o+7+dl+sl]), o+7+dl, sl),
		f("Protected payload", fmt.Sprintf("%d bytes", end-o-7-dl-sl), o+7+dl+sl, end-o-7-dl-sl)}
	l.Summary = kind
	p.res.Info = "QUIC " + kind + ", DCID " + fmt.Sprintf("%x", b[o+6:o+6+dl])
}

/* ---------- HTTP (single segment view) ---------- */

var methods = []string{"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE ", "NOTIFY ", "M-SEARCH ", "SUBSCRIBE "}

func looksHTTP(b []byte) bool {
	if bytes.HasPrefix(b, []byte("HTTP/1.")) {
		return true
	}
	for _, m := range methods {
		if bytes.HasPrefix(b, []byte(m)) {
			return true
		}
	}
	return false
}

// httpHead decodes the start line and headers found in this one segment;
// the full message, across segments, is decoded by the stream view.
func (p *pkt) httpHead(o, end int, name string) {
	b := p.b[o:end]
	if !looksHTTP(b) {
		p.data(o, end)
		return
	}
	l := p.layer(name, o, end-o)
	pos := 0
	var hdrs []Field
	start := ""
	ctype := ""
	for pos < len(b) {
		i := bytes.Index(b[pos:], []byte("\n"))
		if i < 0 {
			hdrs = append(hdrs, f("(continues in the next segment)", "", o+pos, len(b)-pos))
			pos = len(b)
			break
		}
		line := strings.TrimRight(string(b[pos:pos+i]), "\r")
		if start == "" {
			start = line
			l.Fields = append(l.Fields, f("Start line", line, o+pos, i+1))
		} else if line == "" {
			pos += i + 1
			break
		} else {
			k, v, _ := strings.Cut(line, ":")
			v = strings.TrimSpace(v)
			if strings.EqualFold(k, "content-type") {
				ctype = v
			}
			hdrs = append(hdrs, f(k, v, o+pos, i+1))
		}
		pos += i + 1
	}
	if len(hdrs) > 0 {
		l.Fields = append(l.Fields, f("Headers", fmt.Sprint(len(hdrs)), hdrs[0].Off, hdrs[len(hdrs)-1].Off+hdrs[len(hdrs)-1].Len-hdrs[0].Off, hdrs...))
	}
	if pos < len(b) {
		l.Fields = append(l.Fields, f("Body", fmt.Sprintf("%d bytes in this segment: %s", len(b)-pos, preview(b[pos:])), o+pos, len(b)-pos))
	}
	info := start
	if ctype != "" && strings.HasPrefix(start, "HTTP/") {
		info += " (" + ctype + ")"
	}
	l.Summary, p.res.Info = info, info
}

/* ---------- TLS (record view) ---------- */

func isTLS(b []byte) bool {
	return len(b) >= 5 && b[0] >= 20 && b[0] <= 23 && b[1] == 3 && b[2] <= 4
}

var tlsVersions = map[int]string{0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
var contentTypes = map[int]string{20: "Change cipher spec", 21: "Alert", 22: "Handshake", 23: "Application data"}
var hsTypes = map[int]string{0: "Hello request", 1: "Client hello", 2: "Server hello", 4: "New session ticket", 8: "Encrypted extensions",
	11: "Certificate", 12: "Server key exchange", 13: "Certificate request", 14: "Server hello done", 15: "Certificate verify",
	16: "Client key exchange", 20: "Finished"}
var extNames = map[int]string{0: "server_name", 5: "status_request", 10: "supported_groups", 11: "ec_point_formats", 13: "signature_algorithms",
	16: "application_layer_protocol_negotiation", 18: "signed_certificate_timestamp", 21: "padding", 23: "extended_master_secret",
	27: "compress_certificate", 35: "session_ticket", 41: "pre_shared_key", 42: "early_data", 43: "supported_versions", 45: "psk_key_exchange_modes",
	49: "post_handshake_auth", 51: "key_share", 0xfe0d: "encrypted_client_hello", 0xff01: "renegotiation_info", 17513: "application_settings"}
var groups = map[int]string{23: "secp256r1", 24: "secp384r1", 25: "secp521r1", 29: "x25519", 30: "x448", 0x11ec: "X25519MLKEM768", 0x6399: "X25519Kyber768"}
var alertDesc = map[int]string{0: "close notify", 10: "unexpected message", 20: "bad record mac", 40: "handshake failure", 42: "bad certificate",
	43: "unsupported certificate", 44: "certificate revoked", 45: "certificate expired", 46: "certificate unknown", 47: "illegal parameter",
	48: "unknown ca", 50: "decode error", 51: "decrypt error", 70: "protocol version", 80: "internal error", 90: "user canceled",
	109: "missing extension", 112: "unrecognized name", 116: "certificate required", 120: "no application protocol"}

func tlsVer(v int) string {
	if s, ok := tlsVersions[v]; ok {
		return fmt.Sprintf("%s (0x%04x)", s, v)
	}
	if v&0x0f0f == 0x0a0a {
		return fmt.Sprintf("GREASE (0x%04x)", v)
	}
	return fmt.Sprintf("0x%04x", v)
}

func cipherName(id int) string {
	if id&0x0f0f == 0x0a0a {
		return fmt.Sprintf("GREASE (0x%04x)", id)
	}
	return fmt.Sprintf("%s (0x%04x)", tls.CipherSuiteName(uint16(id)), id)
}

func (p *pkt) tls(o, end int) {
	b := p.b
	l := p.layer("TLS", o, end-o)
	var infos []string
	for q := o; q < end; {
		if !isTLS(b[q:end]) {
			l.Fields = append(l.Fields, f("Continuation data", fmt.Sprintf("%d bytes", end-q), q, end-q))
			break
		}
		ct, ver, n := int(b[q]), u16(b, q+1), u16(b, q+3)
		body, rend := q+5, q+5+n
		partial := rend > end
		if partial {
			rend = end
		}
		rec := []Field{f("Content type", fmt.Sprintf("%s (%d)", contentTypes[ct], ct), q, 1), f("Version", tlsVer(ver), q+1, 2), f("Length", fmt.Sprint(n), q+3, 2)}
		title := contentTypes[ct]
		switch ct {
		case 22:
			hs, info := p.handshake(body, rend)
			rec = append(rec, hs...)
			if info != "" {
				title = info
			}
		case 21:
			if rend-body >= 2 && n == 2 {
				lv := map[byte]string{1: "warning", 2: "fatal"}[b[body]]
				d := alertDesc[int(b[body+1])]
				rec = append(rec, f("Level", lv, body, 1), f("Description", d, body+1, 1))
				title = "Alert (" + lv + ": " + d + ")"
			} else {
				rec = append(rec, f("Encrypted alert", fmt.Sprintf("%d bytes", n), body, rend-body))
				title = "Encrypted alert"
			}
		case 23:
			rec = append(rec, f("Encrypted application data", fmt.Sprintf("%d bytes", n), body, rend-body))
		case 20:
			rec = append(rec, f("Change cipher spec message", "", body, rend-body))
		}
		if partial {
			title += " (continues in the next segment)"
		}
		l.Fields = append(l.Fields, f("Record: "+title, "", q, rend-q, rec...))
		if len(infos) == 0 || infos[len(infos)-1] != title {
			infos = append(infos, title)
		}
		q = rend
	}
	info := strings.Join(infos, ", ")
	l.Summary, p.res.Info = info, info
}

func (p *pkt) handshake(o, end int) ([]Field, string) {
	b := p.b
	var out []Field
	var infos []string
	for q := o; q+4 <= end; {
		t, n := int(b[q]), int(b[q+1])<<16|u16(b, q+2)
		name := hsTypes[t]
		if name == "" {
			// TLS 1.3 / after ChangeCipherSpec: this is encrypted.
			out = append(out, f("Encrypted handshake message", fmt.Sprintf("%d bytes", end-o), o, end-o))
			return out, "Encrypted handshake message"
		}
		hend := min(q+4+n, end)
		kids := []Field{f("Type", fmt.Sprintf("%s (%d)", name, t), q, 1), f("Length", fmt.Sprint(n), q+1, 3)}
		info := name
		switch t {
		case 1, 2:
			var more []Field
			more, info = p.hello(t == 1, q+4, hend)
			kids = append(kids, more...)
		case 11:
			kids = append(kids, p.certs(q+4, hend)...)
		}
		out = append(out, f(name, "", q, hend-q, kids...))
		infos = append(infos, info)
		q = q + 4 + n
	}
	return out, strings.Join(infos, ", ")
}

func (p *pkt) hello(client bool, o, end int) ([]Field, string) {
	b := p.b
	if end-o < 38 {
		return nil, map[bool]string{true: "Client hello", false: "Server hello"}[client]
	}
	out := []Field{f("Version", tlsVer(u16(b, o)), o, 2), f("Random", fmt.Sprintf("%x", b[o+2:o+34]), o+2, 32)}
	q := o + 34
	sl := int(b[q])
	out = append(out, f("Session ID", fmt.Sprintf("%x", b[q+1:min(q+1+sl, end)]), q, 1+sl))
	q += 1 + sl
	cipher := 0
	if client {
		if q+2 > end {
			return out, "Client hello"
		}
		cl := u16(b, q)
		var cs []Field
		for i := q + 2; i+2 <= min(q+2+cl, end); i += 2 {
			cs = append(cs, f("Cipher suite", cipherName(u16(b, i)), i, 2))
		}
		out = append(out, f("Cipher suites", fmt.Sprintf("%d suites", cl/2), q, 2+cl, cs...))
		q += 2 + cl
		if q >= end {
			return out, "Client hello"
		}
		q += 1 + int(b[q]) // compression methods
	} else {
		if q+3 > end {
			return out, "Server hello"
		}
		cipher = u16(b, q)
		out = append(out, f("Cipher suite", cipherName(cipher), q, 2), f("Compression method", fmt.Sprint(b[q+2]), q+2, 1))
		q += 3
	}
	sni, alpn, ver := "", "", 0
	if q+2 <= end {
		el := u16(b, q)
		var exts []Field
		for e := q + 2; e+4 <= min(q+2+el, end); {
			et, en := u16(b, e), u16(b, e+2)
			d, dend := e+4, min(e+4+en, end)
			name := extNames[et]
			if name == "" {
				name = fmt.Sprintf("unknown (%d)", et)
				if et&0x0f0f == 0x0a0a {
					name = fmt.Sprintf("GREASE (0x%04x)", et)
				}
			}
			val := fmt.Sprintf("%d bytes", en)
			switch et {
			case 0:
				if dend-d >= 5 {
					l := u16(b, d+3)
					sni = string(b[d+5 : min(d+5+l, dend)])
					val = sni
				}
			case 16:
				var ps []string
				for i := d + 2; i < dend; {
					l := int(b[i])
					ps = append(ps, string(b[i+1:min(i+1+l, dend)]))
					i += 1 + l
				}
				val = strings.Join(ps, ", ")
				if !client && len(ps) > 0 {
					alpn = ps[0]
				}
			case 43:
				var vs []string
				if client && dend > d {
					for i := d + 1; i+2 <= dend; i += 2 {
						vs = append(vs, tlsVer(u16(b, i)))
					}
				} else if dend-d >= 2 {
					ver = u16(b, d)
					vs = append(vs, tlsVer(ver))
				}
				val = strings.Join(vs, ", ")
			case 10:
				var gs []string
				for i := d + 2; i+2 <= dend; i += 2 {
					g := u16(b, i)
					if s := groups[g]; s != "" {
						gs = append(gs, s)
					} else {
						gs = append(gs, fmt.Sprintf("0x%04x", g))
					}
				}
				val = strings.Join(gs, ", ")
			case 51:
				var gs []string
				i := d
				if client {
					i += 2
				}
				for i+4 <= dend {
					g := u16(b, i)
					s := groups[g]
					if s == "" {
						s = fmt.Sprintf("0x%04x", g)
					}
					gs = append(gs, s)
					if !client {
						break
					}
					i += 4 + u16(b, i+2)
				}
				val = strings.Join(gs, ", ")
			}
			exts = append(exts, f("Extension: "+name, val, e, dend-e))
			e = e + 4 + en
		}
		out = append(out, f("Extensions", fmt.Sprintf("%d", len(exts)), q, min(2+el, end-q), exts...))
	}
	if client {
		if sni != "" {
			return out, "Client hello (SNI=" + sni + ")"
		}
		return out, "Client hello"
	}
	v := tlsVersions[ver]
	if v == "" {
		v = tlsVersions[u16(b, o)]
	}
	info := "Server hello, " + v + ", " + tls.CipherSuiteName(uint16(cipher))
	if alpn != "" {
		info += ", ALPN " + alpn
	}
	return out, info
}

func (p *pkt) certs(o, end int) []Field {
	b := p.b
	if end-o < 3 {
		return nil
	}
	var out []Field
	total := int(b[o])<<16 | u16(b, o+1)
	for q := o + 3; q+3 <= min(o+3+total, end); {
		n := int(b[q])<<16 | u16(b, q+1)
		if q+3+n > end {
			out = append(out, f("Certificate", "(continues in the next segment)", q, end-q))
			break
		}
		c, err := x509.ParseCertificate(b[q+3 : q+3+n])
		if err != nil {
			out = append(out, f("Certificate", "could not be parsed: "+err.Error(), q, 3+n))
		} else {
			out = append(out, f("Certificate", c.Subject.CommonName, q, 3+n,
				f("Subject", c.Subject.String(), q+3, n), f("Issuer", c.Issuer.String(), q+3, n),
				f("Valid from", c.NotBefore.UTC().Format(time.DateOnly), q+3, n), f("Valid until", c.NotAfter.UTC().Format(time.DateOnly), q+3, n),
				f("Names", strings.Join(c.DNSNames, ", "), q+3, n), f("Serial number", c.SerialNumber.Text(16), q+3, n)))
		}
		q += 3 + n
	}
	return out
}
