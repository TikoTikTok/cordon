package traffic

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// ---- driverless capture ----

// Sniffer reads every IPv4 packet on one adapter through a raw socket in
// receive-all mode (SIO_RCVALL). It needs administrator rights but no driver.
// It only observes: packets are never held, changed or dropped.
type Sniffer struct {
	fd   syscall.Handle
	stop atomic.Bool
	wg   sync.WaitGroup
}

const sioRcvAll = 0x98000001

// StartSniffer binds to the adapter address and feeds packets to observe.
func StartSniffer(bind netip.Addr, observe func(raw []byte)) (*Sniffer, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_IP)
	if err != nil {
		return nil, fmt.Errorf("raw socket: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: bind.As4()}); err != nil {
		_ = syscall.Closesocket(fd)
		return nil, fmt.Errorf("bind %s: %w", bind, err)
	}
	on, ret := uint32(1), uint32(0)
	if err := syscall.WSAIoctl(fd, sioRcvAll, (*byte)(unsafe.Pointer(&on)), 4, nil, 0, &ret, nil, 0); err != nil {
		_ = syscall.Closesocket(fd)
		return nil, fmt.Errorf("receive-all mode: %w", err)
	}
	s := &Sniffer{fd: fd}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		buf := make([]byte, 0xFFFF)
		for !s.stop.Load() {
			wb := syscall.WSABuf{Len: uint32(len(buf)), Buf: &buf[0]}
			var n, flags uint32
			if err := syscall.WSARecv(fd, &wb, 1, &n, &flags, nil, nil); err != nil {
				if s.stop.Load() {
					return
				}
				time.Sleep(20 * time.Millisecond)
				continue
			}
			if n > 0 {
				observe(buf[:n])
			}
		}
	}()
	return s, nil
}

func (s *Sniffer) Stop() {
	if s.stop.Swap(true) {
		return
	}
	_ = syscall.Closesocket(s.fd)
	s.wg.Wait()
}

// ---- simulation (dry-run only) ----

// BuildPacket makes a minimal IPv4 packet with a TCP or UDP header and a
// zero-filled payload. Used by the simulator and by tests.
func BuildPacket(proto uint8, src, dst netip.Addr, sport, dport uint16, flags uint8, payload int) []byte {
	hl := 8
	if proto == 6 {
		hl = 20
	}
	b := make([]byte, 20+hl+payload)
	b[0], b[8], b[9] = 0x45, 64, proto
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	copy(b[12:16], src.AsSlice())
	copy(b[16:20], dst.AsSlice())
	binary.BigEndian.PutUint16(b[20:], sport)
	binary.BigEndian.PutUint16(b[22:], dport)
	if proto == 6 {
		b[32], b[33] = 5<<4, flags
	} else {
		binary.BigEndian.PutUint16(b[24:], uint16(hl+payload))
	}
	return b
}

type simFlow struct {
	proto          uint8
	client, remote netip.Addr
	cport, rport   uint16
	down, up       int // bytes per 100 ms
	left           int // ticks remaining
	allowed        bool
	started        bool
}

// Simulate feeds made-up traffic into the recorder until stop is closed, so
// the interface can be explored in dry-run mode. clients supplies the current
// lease addresses.
func Simulate(r *Recorder, clients func() []netip.Addr, stop <-chan struct{}) {
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	type dest struct {
		ip   string
		name string
		port uint16
		p    uint8
		down int
		up   int
		ok   bool
	}
	dests := []dest{
		{"203.0.113.10", "cdn.example.com", 443, 6, 42000, 1500, true},
		{"203.0.113.24", "updates.example.net", 443, 6, 90000, 900, true},
		{"198.51.100.7", "api.example.org", 443, 6, 3000, 2200, true},
		{"198.51.100.53", "mirror.example.org", 80, 6, 60000, 700, true},
		{"203.0.113.80", "telemetry.example.net", 443, 6, 400, 5200, true},
		{"198.51.100.99", "ntp.example.org", 123, 17, 90, 90, true},
		{"192.168.1.20", "", 445, 6, 0, 120, false},
		{"203.0.113.200", "", 4444, 6, 0, 200, false},
	}
	for _, d := range dests {
		if d.name != "" {
			r.Name(netip.MustParseAddr(d.ip), d.name)
		}
	}
	fallback := []netip.Addr{r.subnet.Addr().Next().Next(), r.subnet.Addr().Next().Next().Next()}
	var flows []*simFlow
	tick := 0
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		cl := clients()
		if len(cl) == 0 {
			cl = fallback
		}
		if len(flows) < 4+len(cl)*3 && rng.Intn(4) == 0 {
			d := dests[rng.Intn(len(dests))]
			scale := 0.2 + rng.Float64()*1.6
			flows = append(flows, &simFlow{proto: d.p, client: cl[rng.Intn(len(cl))], remote: netip.MustParseAddr(d.ip),
				cport: uint16(49152 + rng.Intn(16000)), rport: d.port, down: int(float64(d.down) * scale), up: int(float64(d.up) * scale),
				left: 30 + rng.Intn(400), allowed: d.ok})
		}
		tick++
		if tick%40 == 8 {
			showcase(r, cl[rng.Intn(len(cl))], rng)
		}
		// A little DNS chatter to this PC.
		if rng.Intn(6) == 0 {
			c := cl[rng.Intn(len(cl))]
			sp := uint16(49152 + rng.Intn(16000))
			r.Observe(BuildPacket(17, c, r.host, sp, 53, 0, 40), true)
			r.Observe(BuildPacket(17, r.host, c, 53, sp, 0, 90), true)
		}
		keep := flows[:0]
		for _, f := range flows {
			emit := func(up bool, total int, flags uint8) {
				for total > 0 {
					n := total
					if n > 1400 {
						n = 1400
					}
					total -= n
					if up {
						r.Observe(BuildPacket(f.proto, f.client, f.remote, f.cport, f.rport, flags, n), f.allowed)
					} else {
						r.Observe(BuildPacket(f.proto, f.remote, f.client, f.rport, f.cport, flags, n), true)
					}
				}
			}
			jitter := func(v int) int { return int(float64(v) * (0.4 + rng.Float64()*1.2)) }
			if !f.started {
				f.started = true
				emit(true, 1, 0x02) // SYN
			}
			if !f.allowed {
				if f.left%10 == 0 {
					emit(true, 1, 0x02) // retried SYN, dropped
				}
			} else {
				if f.up > 0 {
					emit(true, jitter(f.up)+1, 0x18)
				}
				if f.down > 0 {
					emit(false, jitter(f.down)+1, 0x18)
				}
			}
			f.left--
			if f.left > 0 {
				keep = append(keep, f)
			} else if f.allowed && f.proto == 6 {
				emit(true, 1, 0x11) // FIN
			}
		}
		flows = keep
	}
}

// buildSeg makes an IPv4 packet carrying a TCP segment or UDP datagram with
// the given payload.
func buildSeg(proto uint8, src, dst netip.Addr, sp, dp uint16, seq, ack uint32, flags uint8, payload []byte) []byte {
	b := BuildPacket(proto, src, dst, sp, dp, flags, len(payload))
	hl := 28
	if proto == 6 {
		hl = 40
		binary.BigEndian.PutUint32(b[24:], seq)
		binary.BigEndian.PutUint32(b[28:], ack)
		binary.BigEndian.PutUint16(b[34:], 64240)
	}
	copy(b[hl:], payload)
	return b
}

func dnsMsg(id uint16, name string, resp bool, ip netip.Addr) []byte {
	m := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	if resp {
		m[2], m[3], m[7] = 0x81, 0x80, 1
	}
	for _, l := range strings.Split(name, ".") {
		m = append(append(m, byte(len(l))), l...)
	}
	m = append(m, 0, 0, 1, 0, 1)
	if resp {
		m = append(m, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0x0e, 0x10, 0, 4)
		m = append(m, ip.AsSlice()...)
	}
	return m
}

var simHello []byte

// tlsClientHello records a real ClientHello for the simulator.
func tlsClientHello() []byte {
	if simHello != nil {
		return simHello
	}
	a, b := net.Pipe()
	go func() {
		_ = tls.Client(a, &tls.Config{ServerName: "cdn.example.com", NextProtos: []string{"h2", "http/1.1"}}).Handshake()
	}()
	buf := make([]byte, 4096)
	_ = b.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _ := b.Read(buf)
	a.Close()
	b.Close()
	simHello = buf[:n]
	return simHello
}

func gzipped(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

// showcase plays a short, realistic exchange so the packet inspector has
// something to decode in dry-run: DNS, HTTP with JSON and XML bodies, and
// the start of a TLS connection.
func showcase(r *Recorder, c netip.Addr, rng *rand.Rand) {
	api := netip.MustParseAddr("198.51.100.7")
	id := uint16(rng.Intn(65535))
	sp := uint16(49152 + rng.Intn(16000))
	r.Observe(buildSeg(17, c, r.host, sp, 53, 0, 0, 0, dnsMsg(id, "api.example.org", false, api)), true)
	r.Observe(buildSeg(17, r.host, c, 53, sp, 0, 0, 0, dnsMsg(id, "api.example.org", true, api)), true)

	devices := `{"devices":[{"name":"kali","ip":"10.77.0.100","mac":"08:00:27:4e:66:a1","online":true,"tags":["lab","attacker"]},` +
		`{"name":"win11-test","ip":"10.77.0.101","mac":"08:00:27:9c:12:0b","online":false,"tags":[]}],"total":2,"generated":"` + time.Now().UTC().Format(time.RFC3339) + `"}`
	z := gzipped(devices)
	var chunked bytes.Buffer
	for i := 0; i < len(z); i += 64 {
		part := z[i:min(i+64, len(z))]
		fmt.Fprintf(&chunked, "%x\r\n", len(part))
		chunked.Write(part)
		chunked.WriteString("\r\n")
	}
	chunked.WriteString("0\r\n\r\n")
	note := `{"title":"scan finished","severity":"info","hosts":[1,2,3]}`
	feed := `<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>Lab feed</title>` +
		`<item><title>Firmware 2.1 released</title><link>http://api.example.org/fw/2.1</link><pubDate>Mon, 30 Nov 2026 09:00:00 GMT</pubDate></item>` +
		`<item><title>Maintenance window</title><link>http://api.example.org/maint</link></item></channel></rss>`
	ex := [][2][]byte{
		{[]byte("GET /api/v1/devices?online=any HTTP/1.1\r\nHost: api.example.org\r\nUser-Agent: lab-agent/1.4\r\nAccept: application/json\r\nAccept-Encoding: gzip\r\n\r\n"),
			append([]byte("HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nServer: nginx\r\n\r\n"), chunked.Bytes()...)},
		{[]byte(fmt.Sprintf("POST /api/v1/notes HTTP/1.1\r\nHost: api.example.org\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(note), note)),
			[]byte("HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 27\r\nLocation: /api/v1/notes/42\r\n\r\n{\"id\":42,\"status\":\"stored\"}")},
		{[]byte("GET /feed.xml HTTP/1.1\r\nHost: api.example.org\r\nAccept: application/rss+xml\r\n\r\n"),
			[]byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/rss+xml\r\nContent-Length: %d\r\n\r\n%s", len(feed), feed))},
	}
	sp = uint16(49152 + rng.Intn(16000))
	cs, ss := rng.Uint32(), rng.Uint32()
	r.Observe(buildSeg(6, c, api, sp, 80, cs, 0, 0x02, nil), true)
	r.Observe(buildSeg(6, api, c, 80, sp, ss, cs+1, 0x12, nil), true)
	cs, ss = cs+1, ss+1
	r.Observe(buildSeg(6, c, api, sp, 80, cs, ss, 0x10, nil), true)
	send := func(from, to netip.Addr, fp, tp uint16, seq *uint32, ack uint32, b []byte) {
		for i := 0; i < len(b); i += 1400 {
			part := b[i:min(i+1400, len(b))]
			r.Observe(buildSeg(6, from, to, fp, tp, *seq, ack, 0x18, part), true)
			*seq += uint32(len(part))
		}
	}
	for _, e := range ex {
		send(c, api, sp, 80, &cs, ss, e[0])
		send(api, c, 80, sp, &ss, cs, e[1])
		r.Observe(buildSeg(6, c, api, sp, 80, cs, ss, 0x10, nil), true)
	}
	r.Observe(buildSeg(6, c, api, sp, 80, cs, ss, 0x11, nil), true)
	r.Observe(buildSeg(6, api, c, 80, sp, ss, cs+1, 0x11, nil), true)

	cdn := netip.MustParseAddr("203.0.113.10")
	sp = uint16(49152 + rng.Intn(16000))
	cs = rng.Uint32()
	r.Observe(buildSeg(6, c, cdn, sp, 443, cs, 0, 0x02, nil), true)
	r.Observe(buildSeg(6, c, cdn, sp, 443, cs+1, 1, 0x18, tlsClientHello()), true)
}
