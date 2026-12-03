package stream

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func tcpPkt(src, dst [4]byte, sp, dp uint16, seq uint32, flags byte, payload []byte) []byte {
	ip := []byte{0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 6, 0, 0}
	ip = append(append(ip, src[:]...), dst[:]...)
	binary.BigEndian.PutUint16(ip[2:], uint16(40+len(payload)))
	h := make([]byte, 20)
	binary.BigEndian.PutUint16(h, sp)
	binary.BigEndian.PutUint16(h[2:], dp)
	binary.BigEndian.PutUint32(h[4:], seq)
	h[12], h[13] = 5<<4, flags
	return append(append(ip, h...), payload...)
}

var cli, srv = [4]byte{192, 168, 0, 3}, [4]byte{10, 0, 0, 80}

// conv turns two byte streams into TCP packets, cut into segments of size n.
func conv(c2s, s2c []byte, n int, shuffle bool) []Seg {
	t0 := time.Unix(1700000000, 0)
	var segs []Seg
	add := func(raw []byte) {
		segs = append(segs, Seg{T: t0.Add(time.Duration(len(segs)) * time.Millisecond), Raw: raw})
	}
	add(tcpPkt(cli, srv, 50000, 80, 999, 0x02, nil))
	add(tcpPkt(srv, cli, 80, 50000, 4999, 0x12, nil))
	cut := func(b []byte, from, to [4]byte, sp, dp uint16, isn uint32) {
		var pk [][]byte
		for i := 0; i < len(b); i += n {
			pk = append(pk, tcpPkt(from, to, sp, dp, isn+uint32(i), 0x18, b[i:min(i+n, len(b))]))
		}
		if shuffle && len(pk) > 2 {
			pk[0], pk[1] = pk[1], pk[0]    // out of order
			pk = append(pk, pk[len(pk)-1]) // retransmission
		}
		for _, p := range pk {
			add(p)
		}
	}
	cut(c2s, cli, srv, 50000, 80, 1000)
	cut(s2c, srv, cli, 80, 50000, 5000)
	return segs
}

func gz(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write([]byte(s))
	w.Close()
	return b.Bytes()
}

func TestHTTP1(t *testing.T) {
	jsonBody := `{"devices":[{"name":"kali","ip":"10.77.0.100"}],"ok":true}`
	z := gz(jsonBody)
	var chunked bytes.Buffer
	chunked.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n")
	for i := 0; i < len(z); i += 10 {
		part := z[i:min(i+10, len(z))]
		chunked.WriteString(strings.ToUpper(string(rune('0' + 0))))
		chunked.Truncate(chunked.Len() - 1)
		chunked.WriteString(hex(len(part)) + "\r\n")
		chunked.Write(part)
		chunked.WriteString("\r\n")
	}
	chunked.WriteString("0\r\n\r\n")
	xml := `<?xml version="1.0"?><feed><item id="1">a</item></feed>`
	resp2 := "HTTP/1.1 200 OK\r\nContent-Type: application/atom+xml\r\nContent-Length: " + itoa(len(xml)) + "\r\n\r\n" + xml
	reqs := "GET /api/devices HTTP/1.1\r\nHost: lab\r\n\r\nPOST /feed HTTP/1.1\r\nHost: lab\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\na=1&b=2"
	for _, sh := range []bool{false, true} {
		c := Build(conv([]byte(reqs), append(chunked.Bytes(), resp2...), 13, sh))
		if c.Client != "192.168.0.3:50000" || c.Server != "10.0.0.80:80" || !c.Opened {
			t.Fatalf("endpoints wrong: %+v", c)
		}
		if sh && c.Retrans == 0 {
			t.Error("retransmission not detected")
		}
		ms := ParseHTTP(c.ClientData, c.ServerData)
		if len(ms) != 4 {
			t.Fatalf("want 4 messages, got %d: %+v", len(ms), ms)
		}
		if ms[0].Method != "GET" || ms[1].Status != 200 || ms[1].Kind != "json" || string(ms[1].Body) != jsonBody || ms[1].Encoding != "gzip" {
			t.Errorf("chunked gzip json wrong: %+v body %q", ms[1], ms[1].Body)
		}
		if ms[2].Kind != "form" || string(ms[2].Body) != "a=1&b=2" || ms[3].Kind != "xml" || string(ms[3].Body) != xml {
			t.Errorf("form/xml wrong: %+v %+v", ms[2], ms[3])
		}
	}
}

func hex(n int) string  { return strings.ToLower(strconvFormat(n, 16)) }
func itoa(n int) string { return strconvFormat(n, 10) }
func strconvFormat(n, base int) string {
	if n == 0 {
		return "0"
	}
	d := "0123456789abcdef"
	s := ""
	for n > 0 {
		s = string(d[n%base]) + s
		n /= base
	}
	return s
}

func TestGapMarked(t *testing.T) {
	segs := conv([]byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n"), []byte("HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n0123456789012345678901234567890123456789"), 10, false)
	segs = append(segs[:len(segs)-3], segs[len(segs)-2:]...) // lose one server segment
	c := Build(segs)
	if c.Gaps != 1 {
		t.Fatalf("gaps = %d", c.Gaps)
	}
	ms := ParseHTTP(c.ClientData, c.ServerData)
	if len(ms) != 2 || ms[1].Note == "" && ms[0].Note == "" {
		t.Errorf("missing bytes not reported: %+v", ms)
	}
}

func TestHTTP2(t *testing.T) {
	enc := func(fields ...string) []byte {
		var b bytes.Buffer
		e := hpack.NewEncoder(&b)
		for i := 0; i < len(fields); i += 2 {
			e.WriteField(hpack.HeaderField{Name: fields[i], Value: fields[i+1]})
		}
		return b.Bytes()
	}
	var c2s, s2c bytes.Buffer
	c2s.WriteString(h2Preface)
	fc := http2.NewFramer(&c2s, nil)
	fc.WriteSettings()
	fc.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: enc(":method", "GET", ":path", "/api/v1/status", ":authority", "example.com", ":scheme", "https"), EndHeaders: true, EndStream: true})
	fc.WriteHeaders(http2.HeadersFrameParam{StreamID: 3, BlockFragment: enc(":method", "POST", ":path", "/x", "content-type", "application/json"), EndHeaders: true})
	fc.WriteData(3, true, []byte(`{"q":1}`))
	fs := http2.NewFramer(&s2c, nil)
	fs.WriteSettings()
	z := gz(`{"status":"green","items":[1,2,3]}`)
	fs.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: enc(":status", "200", "content-type", "application/json", "content-encoding", "gzip"), EndHeaders: true})
	fs.WriteData(1, false, z[:10])
	fs.WriteData(1, true, z[10:])
	fs.WriteHeaders(http2.HeadersFrameParam{StreamID: 3, BlockFragment: enc(":status", "204"), EndHeaders: true, EndStream: true})
	c := Build(conv(c2s.Bytes(), s2c.Bytes(), 17, true))
	ms := ParseHTTP(c.ClientData, c.ServerData)
	if len(ms) != 4 {
		t.Fatalf("want 4 messages, got %d: %+v", len(ms), ms)
	}
	if ms[0].StartLine != "GET /api/v1/status HTTP/2" || ms[1].Status != 200 || ms[1].Kind != "json" || string(ms[1].Body) != `{"status":"green","items":[1,2,3]}` {
		t.Errorf("stream 1 wrong: %+v / %+v %q", ms[0], ms[1], ms[1].Body)
	}
	if ms[2].Method != "POST" || string(ms[2].Body) != `{"q":1}` || ms[3].Status != 204 {
		t.Errorf("stream 3 wrong: %+v %+v", ms[2], ms[3])
	}
}

func TestGarbageNeverPanics(t *testing.T) {
	for _, s := range []string{"GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", h2Preface + "\x00\x00\x05\x01\x04\x00\x00\x00\x01\xff\xff\xff\xff\xff", "HTTP/1.1 200\r\nContent-Encoding: br\r\n\r\n\x01\x02"} {
		for i := 0; i <= len(s); i++ {
			c := Build(conv([]byte(s[:i]), []byte(s[:i]), 3, true))
			ParseHTTP(c.ClientData, c.ServerData)
		}
	}
}
