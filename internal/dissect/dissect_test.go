package dissect

import (
	"crypto/tls"
	"encoding/binary"
	"math/rand"
	"net"
	"strings"
	"testing"
)

func ipPacket(proto byte, l4 []byte) []byte {
	ip := []byte{0x45, 0, 0, 0, 0x12, 0x34, 0x40, 0, 64, proto, 0, 0, 192, 168, 0, 3, 93, 184, 216, 34}
	binary.BigEndian.PutUint16(ip[2:], uint16(20+len(l4)))
	return append(ip, l4...)
}

func tcpSeg(sp, dp uint16, flags byte, opts, payload []byte) []byte {
	h := make([]byte, 20)
	binary.BigEndian.PutUint16(h, sp)
	binary.BigEndian.PutUint16(h[2:], dp)
	binary.BigEndian.PutUint32(h[4:], 1000)
	h[12] = byte((20 + len(opts)) / 4 << 4)
	h[13] = flags
	binary.BigEndian.PutUint16(h[14:], 64240)
	return append(append(h, opts...), payload...)
}

func udpDgram(sp, dp uint16, payload []byte) []byte {
	h := make([]byte, 8)
	binary.BigEndian.PutUint16(h, sp)
	binary.BigEndian.PutUint16(h[2:], dp)
	binary.BigEndian.PutUint16(h[4:], uint16(8+len(payload)))
	return append(h, payload...)
}

var dnsAnswer = []byte{0, 1, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1,
	0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 9, 0, 2, 0xC0, 0x0C,
	0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 93, 184, 216, 34}

func clientHello(t *testing.T) []byte {
	a, b := net.Pipe()
	go func() {
		c := tls.Client(a, &tls.Config{ServerName: "example.com", NextProtos: []string{"h2", "http/1.1"}})
		_ = c.Handshake()
	}()
	buf := make([]byte, 4096)
	n, err := b.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	a.Close()
	b.Close()
	return buf[:n]
}

func samples(t *testing.T) map[string][]byte {
	return map[string][]byte{
		"syn":  ipPacket(6, tcpSeg(51234, 443, 0x02, []byte{2, 4, 5, 0xb4, 1, 3, 3, 8, 4, 2, 0, 0}, nil)),
		"http": ipPacket(6, tcpSeg(51234, 80, 0x18, nil, []byte("GET /api/devices?x=1 HTTP/1.1\r\nHost: lab.local\r\nAccept: application/json\r\n\r\n"))),
		"resp": ipPacket(6, tcpSeg(80, 51234, 0x18, nil, []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 9\r\n\r\n{\"a\":[1]}"))),
		"dns":  ipPacket(17, udpDgram(53, 50000, dnsAnswer)),
		"tls":  ipPacket(6, tcpSeg(51234, 443, 0x18, nil, clientHello(t))),
		"ping": ipPacket(1, []byte{8, 0, 0, 0, 0, 1, 0, 5, 'a', 'b', 'c', 'd'}),
	}
}

func TestDissect(t *testing.T) {
	s := samples(t)
	want := map[string][2]string{
		"syn":  {"TCP", "[SYN]"},
		"http": {"HTTP", "GET /api/devices?x=1 HTTP/1.1"},
		"resp": {"HTTP", "HTTP/1.1 200 OK (application/json)"},
		"dns":  {"DNS", "A example.com → CNAME example.com, A 93.184.216.34"},
		"tls":  {"TLS", "Client hello (SNI=example.com)"},
		"ping": {"ICMP", "Echo (ping) request id=0x0001 seq=5"},
	}
	for k, raw := range s {
		r := Dissect(raw)
		if r.Proto != want[k][0] || !strings.Contains(r.Info, want[k][1]) {
			t.Errorf("%s: proto %q info %q", k, r.Proto, r.Info)
		}
		for _, l := range r.Layers {
			if l.Name == "Malformed" {
				t.Errorf("%s: malformed: %s", k, l.Summary)
			}
			var walk func([]Field)
			walk = func(fs []Field) {
				for _, x := range fs {
					if x.Off < 0 || x.Len < 0 || x.Off+x.Len > len(raw) {
						t.Errorf("%s: field %q range %d+%d outside %d bytes", k, x.Name, x.Off, x.Len, len(raw))
					}
					walk(x.Kids)
				}
			}
			walk(l.Fields)
		}
	}
	r := Dissect(s["syn"])
	if !strings.Contains(fieldText(r), "Maximum segment size=1460") || !strings.Contains(fieldText(r), "Window scale=8") {
		t.Errorf("TCP options not decoded: %s", fieldText(r))
	}
	if !strings.Contains(fieldText(Dissect(s["tls"])), "application_layer_protocol_negotiation=h2, http/1.1") {
		t.Errorf("ALPN not decoded")
	}
}

func fieldText(r Result) string {
	var sb strings.Builder
	var walk func([]Field)
	walk = func(fs []Field) {
		for _, x := range fs {
			sb.WriteString(strings.TrimPrefix(x.Name, "Extension: ") + "=" + x.Value + "\n")
			walk(x.Kids)
		}
	}
	for _, l := range r.Layers {
		walk(l.Fields)
	}
	return sb.String()
}

func TestNeverPanics(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for _, raw := range samples(t) {
		for i := 0; i <= len(raw); i++ {
			Dissect(raw[:i])
		}
		for i := 0; i < 3000; i++ {
			c := append([]byte{}, raw...)
			for j := 0; j < 1+rng.Intn(6); j++ {
				c[20+rng.Intn(len(c)-20)] = byte(rng.Intn(256))
			}
			Dissect(c)
		}
	}
}
