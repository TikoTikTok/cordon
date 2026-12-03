package tlsdec

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"io"
	"math/big"
	mrand "math/rand"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	certOnce sync.Once
	testCert tls.Certificate
)

func cert(t *testing.T) tls.Certificate {
	certOnce.Do(func() {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "example.test"},
			DNSNames:     []string{"example.test"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			panic(err)
		}
		testCert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	})
	return testCert
}

// clock hands out strictly increasing timestamps shared by both sides.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) next() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(time.Millisecond)
	return c.t
}

type recConn struct {
	net.Conn
	clk    *clock
	mu     sync.Mutex
	chunks []Chunk
}

func (c *recConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.chunks = append(c.chunks, Chunk{T: c.clk.next(), Data: append([]byte(nil), p...)})
	c.mu.Unlock()
	return c.Conn.Write(p)
}

type capture struct {
	client, server     []Chunk
	clientPT, serverPT []byte
	keylog             []byte
}

type opts struct {
	maxVersion   uint16
	suites       []uint16
	serverCurves []tls.CurveID
}

func run(t *testing.T, o opts) *capture {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	clk := &clock{t: time.Unix(1700000000, 0)}
	var klBuf bytes.Buffer
	var klMu sync.Mutex
	kw := writerFunc(func(p []byte) (int, error) { klMu.Lock(); defer klMu.Unlock(); return klBuf.Write(p) })

	var body bytes.Buffer
	for i := 0; body.Len() < 40000; i++ {
		body.WriteString("line ")
		body.WriteString(strings.Repeat(string(rune('a'+i%26)), 50))
		body.WriteString("\n")
	}
	req1 := []byte("GET /index.html HTTP/1.1\r\nHost: example.test\r\n")
	req2 := []byte("User-Agent: test\r\n\r\n")
	respParts := [][]byte{
		[]byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"),
		[]byte("Content-Length: " + itoa(body.Len()) + "\r\n\r\n"),
		body.Bytes()[:3000],
		body.Bytes()[3000:5000],
		body.Bytes()[5000:],
	}

	var sc *recConn
	srvDone := make(chan error, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			srvDone <- err
			return
		}
		sc = &recConn{Conn: raw, clk: clk}
		cfg := &tls.Config{
			Certificates:     []tls.Certificate{cert(t)},
			NextProtos:       []string{"http/1.1"},
			MaxVersion:       o.maxVersion,
			CipherSuites:     o.suites,
			CurvePreferences: o.serverCurves,
		}
		conn := tls.Server(sc, cfg)
		defer conn.Close()
		br := bufio.NewReader(conn)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				srvDone <- err
				return
			}
			if line == "\r\n" {
				break
			}
		}
		for _, p := range respParts {
			if _, err := conn.Write(p); err != nil {
				srvDone <- err
				return
			}
		}
		_, _ = io.Copy(io.Discard, br) // until client close_notify
		srvDone <- nil
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cc := &recConn{Conn: raw, clk: clk}
	conn := tls.Client(cc, &tls.Config{
		ServerName:         "example.test",
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
		MaxVersion:         o.maxVersion,
		CipherSuites:       o.suites,
		KeyLogWriter:       kw,
	})
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := conn.Write(req1); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(req2); err != nil {
		t.Fatal(err)
	}
	want := bytes.Join(respParts, nil)
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("tls exchange mismatch")
	}
	conn.Close()
	if err := <-srvDone; err != nil {
		t.Fatal(err)
	}
	cc.mu.Lock()
	sc.mu.Lock()
	defer cc.mu.Unlock()
	defer sc.mu.Unlock()
	klMu.Lock()
	defer klMu.Unlock()
	return &capture{
		client:   cc.chunks,
		server:   sc.chunks,
		clientPT: append(append([]byte(nil), req1...), req2...),
		serverPT: want,
		keylog:   append([]byte(nil), klBuf.Bytes()...),
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func itoa(n int) string { return strconv.Itoa(n) }

func joinChunks(cs []Chunk) []byte {
	var b []byte
	for _, c := range cs {
		b = append(b, c.Data...)
	}
	return b
}

func checkFull(t *testing.T, c *capture, s *Session, version, cipher string) {
	t.Helper()
	if !s.Decrypted || s.Note != "" {
		t.Fatalf("not decrypted: %+v", s.Note)
	}
	if s.Version != version {
		t.Errorf("version %q want %q", s.Version, version)
	}
	if s.Cipher != cipher {
		t.Errorf("cipher %q want %q", s.Cipher, cipher)
	}
	if s.SNI != "example.test" {
		t.Errorf("SNI %q", s.SNI)
	}
	if s.ALPN != "http/1.1" {
		t.Errorf("ALPN %q", s.ALPN)
	}
	if !reflect.DeepEqual(s.Offered, []string{"h2", "http/1.1"}) {
		t.Errorf("offered %v", s.Offered)
	}
	if got := joinChunks(s.Client); !bytes.Equal(got, c.clientPT) {
		t.Errorf("client plaintext mismatch: got %q", got)
	}
	if got := joinChunks(s.Server); !bytes.Equal(got, c.serverPT) {
		t.Errorf("server plaintext mismatch: got %d bytes want %d", len(got), len(c.serverPT))
	}
	if len(s.Client) < 2 || len(s.Server) < 3 {
		t.Errorf("expected one chunk per write: client %d server %d", len(s.Client), len(s.Server))
	}
	for _, ch := range append(append([]Chunk(nil), s.Client...), s.Server...) {
		if ch.T.IsZero() || ch.Gap {
			t.Errorf("bad output chunk %+v", ch.T)
		}
	}
}

func rechunk(in []Chunk, n int) []Chunk {
	var out []Chunk
	for _, c := range in {
		for i := 0; i < len(c.Data); i += n {
			j := i + n
			if j > len(c.Data) {
				j = len(c.Data)
			}
			out = append(out, Chunk{T: c.T, Data: c.Data[i:j]})
		}
	}
	return out
}

var cases = []struct {
	name    string
	o       opts
	version string
	cipher  string
}{
	{"TLS13", opts{}, "TLS 1.3", ""},
	{"TLS13_HRR", opts{serverCurves: []tls.CurveID{tls.CurveP384}}, "TLS 1.3", ""},
	{"TLS12_AES128GCM", opts{maxVersion: tls.VersionTLS12, suites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}}, "TLS 1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
	{"TLS12_AES256GCM", opts{maxVersion: tls.VersionTLS12, suites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384}}, "TLS 1.2", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"},
	{"TLS12_CHACHA", opts{maxVersion: tls.VersionTLS12, suites: []uint16{tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256}}, "TLS 1.2", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"},
}

func TestDecrypt(t *testing.T) {
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := run(t, tc.o)
			kl := ParseKeyLog(bytes.NewReader(c.keylog))
			if kl.Len() != 1 {
				t.Fatalf("keylog len %d", kl.Len())
			}
			s := Decrypt(c.client, c.server, kl)
			cipher := tc.cipher
			if cipher == "" {
				cipher = s.Cipher
				if !strings.HasPrefix(cipher, "TLS_AES_") && !strings.HasPrefix(cipher, "TLS_CHACHA20") {
					t.Errorf("unexpected 1.3 cipher %q", cipher)
				}
			}
			checkFull(t, c, s, tc.version, cipher)

			for _, n := range []int{1, 7} {
				s2 := Decrypt(rechunk(c.client, n), rechunk(c.server, n), kl)
				if !reflect.DeepEqual(s, s2) {
					t.Errorf("rechunk %d: different output (note %q)", n, s2.Note)
				}
			}
		})
	}
}

func hsMsgBytes(typ byte, body []byte) []byte {
	n := len(body)
	return append([]byte{typ, byte(n >> 16), byte(n >> 8), byte(n)}, body...)
}

func plainRec(typ byte, body []byte) []byte {
	return append([]byte{typ, 3, 3, byte(len(body) >> 8), byte(len(body))}, body...)
}

func seal13(a *aeadState, inner byte, pt []byte) []byte {
	in := append(append([]byte(nil), pt...), inner, 0, 0) // two bytes of padding
	n := len(in) + a.aead.Overhead()
	hdr := []byte{23, 3, 3, byte(n >> 8), byte(n)}
	out := a.aead.Seal(append([]byte(nil), hdr...), a.xorNonce(), in, hdr)
	a.seq++
	return out
}

// TestTLS13Synthetic covers every TLS 1.3 suite (crypto/tls does not let a
// test choose one) plus KeyUpdate, early data and NewSessionTicket handling.
func TestTLS13Synthetic(t *testing.T) {
	for id, st := range suites13 {
		t.Run(tls.CipherSuiteName(id), func(t *testing.T) {
			cr := bytes.Repeat([]byte{0x11}, 32)
			sr := bytes.Repeat([]byte{0x22}, 32)
			hl := st.hash().Size()
			sec := func(b byte) []byte { return bytes.Repeat([]byte{b}, hl) }
			chs, shs, cts, sts := sec(1), sec(2), sec(3), sec(4)

			chBody := append([]byte{3, 3}, cr...)
			chBody = append(chBody, 0, 0, 2, byte(id>>8), byte(id), 1, 0)
			alpnExt := []byte{0, 16, 0, 5, 0, 3, 2, 'h', '2'}
			sniExt := []byte{0, 0, 0, 9, 0, 7, 0, 0, 4, 'a', '.', 'b', 'c'}
			exts := append(append([]byte(nil), sniExt...), alpnExt...)
			chBody = append(chBody, byte(len(exts)>>8), byte(len(exts)))
			chBody = append(chBody, exts...)

			shBody := append([]byte{3, 3}, sr...)
			shBody = append(shBody, 0, byte(id>>8), byte(id), 0, 0, 6, 0, 43, 0, 2, 3, 4)

			cHS, sHS := st.keys(chs), st.keys(shs)
			cApp, sApp := st.keys(cts), st.keys(sts)
			early := st.keys(sec(9))

			var server []Chunk
			ts := time.Unix(100, 0)
			add := func(dst *[]Chunk, b []byte) {
				ts = ts.Add(time.Second)
				*dst = append(*dst, Chunk{T: ts, Data: b})
			}
			var client []Chunk
			add(&client, plainRec(22, hsMsgBytes(1, chBody)))
			add(&client, seal13(early, 23, []byte("early data")))
			add(&server, append(plainRec(22, hsMsgBytes(2, shBody)), plainRec(20, []byte{1})...))
			ee := hsMsgBytes(8, []byte{0, 9, 0, 16, 0, 5, 0, 3, 2, 'h', '2'})
			add(&server, seal13(sHS, 22, append(ee, hsMsgBytes(11, []byte{0, 0, 0, 0})...)))
			add(&server, seal13(sHS, 22, hsMsgBytes(20, sec(7))))
			add(&client, plainRec(20, []byte{1}))
			add(&client, seal13(cHS, 22, hsMsgBytes(20, sec(8))))
			add(&client, seal13(cApp, 23, []byte("hello ")))
			add(&server, seal13(sApp, 22, hsMsgBytes(4, []byte("ticket"))))
			add(&server, seal13(sApp, 23, []byte("world")))
			// server KeyUpdate
			add(&server, seal13(sApp, 22, hsMsgBytes(24, []byte{0})))
			next := expandLabel(st.hash, sts, "traffic upd", nil, hl)
			sApp = st.keys(next)
			add(&server, append(seal13(sApp, 23, []byte(" after")), seal13(sApp, 23, []byte(" update"))...))
			add(&client, seal13(cApp, 23, []byte("bye")))

			kl := "CLIENT_HANDSHAKE_TRAFFIC_SECRET " + hexs(cr) + " " + hexs(chs) + "\n" +
				"SERVER_HANDSHAKE_TRAFFIC_SECRET " + hexs(cr) + " " + hexs(shs) + "\n" +
				"CLIENT_TRAFFIC_SECRET_0 " + hexs(cr) + " " + hexs(cts) + "\n" +
				"SERVER_TRAFFIC_SECRET_0 " + hexs(cr) + " " + hexs(sts) + "\n"
			s := Decrypt(client, server, ParseKeyLog(strings.NewReader(kl)))
			if !s.Decrypted || s.Note != "" {
				t.Fatalf("note %q", s.Note)
			}
			if s.Version != "TLS 1.3" || s.SNI != "a.bc" || s.ALPN != "h2" || len(s.Offered) != 1 {
				t.Errorf("metadata %+v", s)
			}
			if string(joinChunks(s.Client)) != "hello bye" || len(s.Client) != 2 {
				t.Errorf("client %q", joinChunks(s.Client))
			}
			if string(joinChunks(s.Server)) != "world after update" || len(s.Server) != 2 {
				t.Errorf("server %q (%d chunks)", joinChunks(s.Server), len(s.Server))
			}
			s2 := Decrypt(rechunk(client, 3), rechunk(server, 3), ParseKeyLog(strings.NewReader(kl)))
			if !reflect.DeepEqual(s, s2) {
				t.Error("rechunk changed output")
			}
		})
	}
}

func hexs(b []byte) string { return hex.EncodeToString(b) }

func TestMissingKey(t *testing.T) {
	for _, tc := range cases[:3] {
		c := run(t, tc.o)
		for _, kl := range []*KeyLog{nil, ParseKeyLog(strings.NewReader("# empty\n"))} {
			s := Decrypt(c.client, c.server, kl)
			if s.Decrypted || len(s.Client) != 0 || len(s.Server) != 0 {
				t.Fatalf("%s: decrypted without keys", tc.name)
			}
			if !strings.Contains(s.Note, "no session keys") {
				t.Errorf("%s: note %q", tc.name, s.Note)
			}
			if s.SNI != "example.test" || s.Version != tc.version || len(s.Offered) != 2 {
				t.Errorf("%s: metadata %+v", tc.name, s)
			}
		}
	}
}

func TestWrongKey(t *testing.T) {
	c := run(t, cases[2].o)
	kl := string(c.keylog)
	i := strings.LastIndexByte(strings.TrimSpace(kl), ' ')
	b := []byte(kl)
	if b[i+1] == '0' {
		b[i+1] = '1'
	} else {
		b[i+1] = '0'
	}
	s := Decrypt(c.client, c.server, ParseKeyLog(bytes.NewReader(b)))
	if s.Decrypted || !strings.Contains(s.Note, "wrong keys") {
		t.Errorf("wrong key: decrypted=%v note=%q", s.Decrypted, s.Note)
	}
}

func TestGap(t *testing.T) {
	for _, tc := range []int{0, 2} {
		c := run(t, cases[tc].o)
		kl := ParseKeyLog(bytes.NewReader(c.keylog))
		server := append([]Chunk(nil), c.server...)
		// Mark a gap before the largest chunk: the final ~35 KB body write.
		idx := 0
		for i := range server {
			if len(server[i].Data) > len(server[idx].Data) {
				idx = i
			}
		}
		server[idx].Gap = true
		s := Decrypt(c.client, server, kl)
		if !strings.Contains(s.Note, "missing") {
			t.Errorf("gap note %q", s.Note)
		}
		got := joinChunks(s.Server)
		if len(got) >= len(c.serverPT) || !bytes.HasPrefix(c.serverPT, got) || len(got) < 5000 {
			t.Errorf("gap output len %d of %d", len(got), len(c.serverPT))
		}
		if !bytes.Equal(joinChunks(s.Client), c.clientPT) {
			t.Error("client direction affected by server gap")
		}
	}
}

func TestNoPanic(t *testing.T) {
	r := mrand.New(mrand.NewSource(1))
	for _, tc := range cases {
		c := run(t, tc.o)
		kl := ParseKeyLog(bytes.NewReader(c.keylog))
		cl, sv := joinChunks(c.client), joinChunks(c.server)
		check := func(a, b []byte) {
			s := Decrypt([]Chunk{{Data: a}}, []Chunk{{Data: b}}, kl)
			if strings.Contains(s.Note, "internal error") {
				t.Fatalf("%s: %s", tc.name, s.Note)
			}
		}
		for i := 0; i < 300; i++ {
			a := append([]byte(nil), cl[:r.Intn(len(cl)+1)]...)
			b := append([]byte(nil), sv[:r.Intn(len(sv)+1)]...)
			check(a, b)
			// flip random bytes
			a2 := append([]byte(nil), cl...)
			b2 := append([]byte(nil), sv...)
			for k := 0; k < 1+r.Intn(4); k++ {
				a2[r.Intn(len(a2))] ^= byte(1 + r.Intn(255))
				b2[r.Intn(len(b2))] ^= byte(1 + r.Intn(255))
			}
			check(a2, b2)
			g := make([]byte, r.Intn(2000))
			r.Read(g)
			check(g, append(append([]byte(nil), sv[:r.Intn(200)]...), g...))
		}
	}
	Decrypt(nil, nil, nil)
	Decrypt([]Chunk{{Gap: true}}, []Chunk{{Data: []byte{22, 3, 3, 0, 0}}}, nil)
}

func TestKeyLogParse(t *testing.T) {
	cr := strings.Repeat("ab", 32)
	in := "# comment\n" +
		"CLIENT_RANDOM " + cr + " " + strings.Repeat("11", 48) + "\n" +
		"CLIENT_TRAFFIC_SECRET_0 " + strings.Repeat("cd", 32) + " " + strings.Repeat("22", 32) + "\n" +
		"EXPORTER_SECRET " + strings.Repeat("ef", 32) + " " + strings.Repeat("33", 32) + "\n" +
		"CLIENT_RANDOM zz 11\n" +
		"garbage\n"
	kl := ParseKeyLog(strings.NewReader(in))
	if kl.Len() != 2 {
		t.Fatalf("len %d", kl.Len())
	}
	kl2, err := LoadKeyLog(filepath.Join(t.TempDir(), "missing.log"))
	if err != nil || kl2.Len() != 0 {
		t.Fatalf("missing file: %v %d", err, kl2.Len())
	}
	p := filepath.Join(t.TempDir(), "k.log")
	os.WriteFile(p, []byte(in), 0o600)
	kl3, err := LoadKeyLog(p)
	if err != nil || kl3.Len() != 2 {
		t.Fatalf("file: %v %d", err, kl3.Len())
	}
}
