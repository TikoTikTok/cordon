package stream

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"cordon/internal/tlsdec"
)

// recConn records every byte written and read, in order, as TCP packets.
type recConn struct {
	net.Conn
	mu         *sync.Mutex
	segs       *[]Seg
	cseq, sseq *uint32
}

func (c *recConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	for i := 0; i < len(b); i += 1200 {
		p := b[i:min(i+1200, len(b))]
		*c.segs = append(*c.segs, Seg{T: time.Now(), Raw: tcpPkt(cli, srv, 50000, 443, *c.cseq, 0x18, p)})
		*c.cseq += uint32(len(p))
	}
	c.mu.Unlock()
	return c.Conn.Write(b)
}

func (c *recConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.mu.Lock()
		for i := 0; i < n; i += 1200 {
			p := append([]byte(nil), b[i:min(i+1200, n)]...)
			*c.segs = append(*c.segs, Seg{T: time.Now(), Raw: tcpPkt(srv, cli, 443, 50000, *c.sseq, 0x18, p)})
			*c.sseq += uint32(len(p))
		}
		c.mu.Unlock()
	}
	return n, err
}

func runHTTPS(t *testing.T, h2 bool, maxVer uint16) (segs []Seg, keys *bytes.Buffer) {
	big := `{"items":[` + strings.Repeat(`{"id":1,"name":"device","tags":["a","b"]},`, 300) + `{"id":2}]}`
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/data.json":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			io.WriteString(z, big)
			z.Close()
		case "/echo":
			b, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/xml")
			w.Write([]byte("<echo>" + string(b) + "</echo>"))
		}
	}))
	ts.EnableHTTP2 = h2
	ts.TLS = &tls.Config{MaxVersion: maxVer}
	ts.StartTLS()
	defer ts.Close()
	keys = &bytes.Buffer{}
	var mu sync.Mutex
	var cseq, sseq uint32 = 1000, 5000
	segs = []Seg{{T: time.Now(), Raw: tcpPkt(cli, srv, 50000, 443, 999, 0x02, nil)}, {T: time.Now(), Raw: tcpPkt(srv, cli, 443, 50000, 4999, 0x12, nil)}}
	tr := &http.Transport{
		TLSClientConfig:    &tls.Config{InsecureSkipVerify: true, KeyLogWriter: keys, ServerName: "lab.example"},
		ForceAttemptHTTP2:  h2,
		DisableCompression: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := net.Dial(network, addr)
			if err != nil {
				return nil, err
			}
			return &recConn{Conn: c, mu: &mu, segs: &segs, cseq: &cseq, sseq: &sseq}, nil
		},
	}
	cl := &http.Client{Transport: tr}
	r1, err := cl.Get(ts.URL + "/data.json")
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(r1.Body)
	r1.Body.Close()
	r2, err := cl.Post(ts.URL+"/echo", "application/json", strings.NewReader(`{"hello":"world"}`))
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(r2.Body)
	r2.Body.Close()
	tr.CloseIdleConnections()
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	return append([]Seg(nil), segs...), keys
}

func TestHTTPSEndToEnd(t *testing.T) {
	for _, tc := range []struct {
		name string
		h2   bool
		ver  uint16
	}{{"h2-tls13", true, tls.VersionTLS13}, {"http1-tls12", false, tls.VersionTLS12}} {
		t.Run(tc.name, func(t *testing.T) {
			segs, keys := runHTTPS(t, tc.h2, tc.ver)
			c := Build(segs)
			s := tlsdec.Decrypt(toT(c.ClientData), toT(c.ServerData), tlsdec.ParseKeyLog(keys))
			if !s.Decrypted || s.SNI != "lab.example" {
				t.Fatalf("not decrypted: %+v", s)
			}
			ms := ParseHTTP(fromT(s.Client), fromT(s.Server))
			if len(ms) != 4 {
				t.Fatalf("want 4 messages, got %d", len(ms))
			}
			if ms[1].Kind != "json" || !strings.HasPrefix(string(ms[1].Body), `{"items":[`) || ms[1].Encoding != "gzip" {
				t.Errorf("json response wrong: kind %s enc %s body %.40q", ms[1].Kind, ms[1].Encoding, ms[1].Body)
			}
			if ms[2].Method != "POST" || string(ms[2].Body) != `{"hello":"world"}` || ms[3].Kind != "xml" {
				t.Errorf("post/xml wrong: %+v / %+v", ms[2], ms[3])
			}
			if tc.h2 && (ms[0].Version != "HTTP/2" || s.ALPN != "h2") {
				t.Errorf("expected HTTP/2, got %s alpn %q", ms[0].Version, s.ALPN)
			}
		})
	}
}

func toT(cs []Chunk) []tlsdec.Chunk {
	out := make([]tlsdec.Chunk, len(cs))
	for i, c := range cs {
		out[i] = tlsdec.Chunk(c)
	}
	return out
}

func fromT(cs []tlsdec.Chunk) []Chunk {
	out := make([]Chunk, len(cs))
	for i, c := range cs {
		out[i] = Chunk(c)
	}
	return out
}
