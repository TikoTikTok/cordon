package tlsdec

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/cryptobyte"
)

// Chunk is a piece of one direction of a TCP stream, in order.
// Gap means bytes are missing between the previous chunk and this one.
type Chunk struct {
	T    time.Time
	Data []byte
	Gap  bool
}

type Session struct {
	Version   string   // "TLS 1.3", "TLS 1.2", ... ("" if no ServerHello seen)
	Cipher    string   // tls.CipherSuiteName of the chosen suite
	SNI       string   // from ClientHello
	ALPN      string   // negotiated protocol
	Offered   []string // ALPN protocols offered in ClientHello
	Decrypted bool     // application data was decrypted
	Note      string   // human-readable reason when not (fully) decrypted
	Client    []Chunk  // decrypted application data client→server, in order
	Server    []Chunk  // decrypted application data server→client, in order
}

const (
	maxDirBytes   = 64 << 20 // work cap per direction
	maxRecordLen  = 16384 + 2048
	maxHSMsgLen   = 1 << 20
	recCCS        = 20
	recAlert      = 21
	recHandshake  = 22
	recAppData    = 23
	recHeartbeat  = 24
	hsClientHello = 1
	hsServerHello = 2
	hsEncExt      = 8
	hsFinished    = 20
	hsKeyUpdate   = 24
	extSNI        = 0
	extALPN       = 16
	extSupVers    = 43
)

const (
	noteNoKeys   = "no session keys for this connection in the key log"
	noteGap      = "bytes missing from the capture"
	noteFail     = "decryption failed (wrong keys?)"
	noteMalform  = "malformed TLS record in the capture"
	noteTooLarge = "capture too large, decryption truncated"
)

var hrrRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// ---------------------------------------------------------------- records

type record struct {
	hdr  [5]byte
	body []byte
	t    time.Time
}

func (r *record) typ() byte { return r.hdr[0] }

// splitRecords reassembles TLS records from one direction. errNote is
// non-empty when parsing stopped early (gap, malformed, too large).
func splitRecords(chunks []Chunk) (recs []record, errNote string) {
	var pending []byte
	var pendT time.Time
	total := 0
	for _, c := range chunks {
		if c.Gap {
			return recs, noteGap
		}
		data := c.Data
		total += len(data)
		if total > maxDirBytes {
			return recs, noteTooLarge
		}
		for len(data) > 0 {
			if len(pending) == 0 {
				pendT = c.T
			}
			var need int
			if len(pending) < 5 {
				need = 5 - len(pending)
			} else {
				need = 5 + int(binary.BigEndian.Uint16(pending[3:5])) - len(pending)
			}
			if need > len(data) {
				need = len(data)
			}
			pending = append(pending, data[:need]...)
			data = data[need:]
			if len(pending) == 5 {
				typ := pending[0]
				n := int(binary.BigEndian.Uint16(pending[3:5]))
				if typ < recCCS || typ > recHeartbeat || pending[1] != 3 || n > maxRecordLen {
					return recs, noteMalform
				}
			}
			if len(pending) >= 5 && len(pending) == 5+int(binary.BigEndian.Uint16(pending[3:5])) {
				var r record
				copy(r.hdr[:], pending[:5])
				r.body = append([]byte(nil), pending[5:]...)
				r.t = pendT
				recs = append(recs, r)
				pending = pending[:0]
			}
		}
	}
	return recs, ""
}

// hsReader reassembles handshake messages that may span records.
type hsReader struct {
	buf    []byte
	broken bool
}

type hsMsg struct {
	typ  byte
	body []byte
}

func (h *hsReader) feed(b []byte) []hsMsg {
	if h.broken {
		return nil
	}
	h.buf = append(h.buf, b...)
	var out []hsMsg
	for len(h.buf) >= 4 {
		n := int(h.buf[1])<<16 | int(h.buf[2])<<8 | int(h.buf[3])
		if n > maxHSMsgLen {
			h.broken = true
			h.buf = nil
			return out
		}
		if len(h.buf) < 4+n {
			break
		}
		out = append(out, hsMsg{typ: h.buf[0], body: append([]byte(nil), h.buf[4:4+n]...)})
		h.buf = h.buf[4+n:]
	}
	if len(h.buf) == 0 {
		h.buf = nil
	}
	return out
}

// ---------------------------------------------------------------- hello parsing

type clientHello struct {
	random  []byte
	sni     string
	offered []string
}

func parseExtensions(s *cryptobyte.String, fn func(typ uint16, data cryptobyte.String)) {
	if s.Empty() {
		return
	}
	var exts cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&exts) {
		return
	}
	for !exts.Empty() {
		var et uint16
		var ed cryptobyte.String
		if !exts.ReadUint16(&et) || !exts.ReadUint16LengthPrefixed(&ed) {
			return
		}
		fn(et, ed)
	}
}

func parseALPNList(ed cryptobyte.String) []string {
	var list cryptobyte.String
	if !ed.ReadUint16LengthPrefixed(&list) {
		return nil
	}
	var out []string
	for !list.Empty() {
		var p cryptobyte.String
		if !list.ReadUint8LengthPrefixed(&p) {
			break
		}
		out = append(out, string(p))
	}
	return out
}

func parseClientHello(body []byte) *clientHello {
	s := cryptobyte.String(body)
	var ver uint16
	var random []byte
	var sid, cs, comp cryptobyte.String
	if !s.ReadUint16(&ver) || !s.ReadBytes(&random, 32) ||
		!s.ReadUint8LengthPrefixed(&sid) || !s.ReadUint16LengthPrefixed(&cs) ||
		!s.ReadUint8LengthPrefixed(&comp) {
		return nil
	}
	ch := &clientHello{random: append([]byte(nil), random...)}
	parseExtensions(&s, func(et uint16, ed cryptobyte.String) {
		switch et {
		case extSNI:
			var list cryptobyte.String
			if !ed.ReadUint16LengthPrefixed(&list) {
				return
			}
			for !list.Empty() {
				var nt uint8
				var name cryptobyte.String
				if !list.ReadUint8(&nt) || !list.ReadUint16LengthPrefixed(&name) {
					return
				}
				if nt == 0 && ch.sni == "" {
					ch.sni = string(name)
				}
			}
		case extALPN:
			ch.offered = parseALPNList(ed)
		}
	})
	return ch
}

type serverHello struct {
	version uint16
	random  []byte
	suite   uint16
	alpn    string
	hrr     bool
}

func parseServerHello(body []byte) *serverHello {
	s := cryptobyte.String(body)
	var ver uint16
	var random []byte
	var sid cryptobyte.String
	var suite uint16
	var comp uint8
	if !s.ReadUint16(&ver) || !s.ReadBytes(&random, 32) ||
		!s.ReadUint8LengthPrefixed(&sid) || !s.ReadUint16(&suite) || !s.ReadUint8(&comp) {
		return nil
	}
	sh := &serverHello{version: ver, random: append([]byte(nil), random...), suite: suite}
	sh.hrr = bytes.Equal(random, hrrRandom)
	parseExtensions(&s, func(et uint16, ed cryptobyte.String) {
		switch et {
		case extSupVers:
			var v uint16
			if ed.ReadUint16(&v) {
				sh.version = v
			}
		case extALPN:
			if p := parseALPNList(ed); len(p) > 0 {
				sh.alpn = p[0]
			}
		}
	})
	return sh
}

func parseEncryptedExtensionsALPN(body []byte) string {
	s := cryptobyte.String(body)
	alpn := ""
	parseExtensions(&s, func(et uint16, ed cryptobyte.String) {
		if et == extALPN {
			if p := parseALPNList(ed); len(p) > 0 {
				alpn = p[0]
			}
		}
	})
	return alpn
}

// ---------------------------------------------------------------- crypto

type aeadState struct {
	aead     cipher.AEAD
	iv       []byte // 12-byte IV (1.3, 1.2 chacha) or 4-byte salt (1.2 GCM)
	explicit bool   // TLS 1.2 GCM explicit nonce
	seq      uint64
}

func newAEAD(key []byte, chacha bool) (cipher.AEAD, error) {
	if chacha {
		return chacha20poly1305.New(key)
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func (a *aeadState) xorNonce() []byte {
	nonce := make([]byte, 12)
	copy(nonce, a.iv)
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], a.seq)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= sb[i]
	}
	return nonce
}

var errOpen = errors.New("aead open failed")

// open13 decrypts a TLS 1.3 record and returns the inner content and type.
func (a *aeadState) open13(r *record) ([]byte, byte, error) {
	if len(r.body) < a.aead.Overhead() {
		return nil, 0, errOpen
	}
	pt, err := a.aead.Open(nil, a.xorNonce(), r.body, r.hdr[:])
	if err != nil {
		return nil, 0, errOpen
	}
	a.seq++
	i := len(pt) - 1
	for i >= 0 && pt[i] == 0 {
		i--
	}
	if i < 0 {
		return nil, 0, errOpen
	}
	return pt[:i], pt[i], nil
}

// open12 decrypts a TLS 1.2 AEAD record.
func (a *aeadState) open12(r *record) ([]byte, error) {
	ct := r.body
	var nonce []byte
	if a.explicit {
		if len(ct) < 8 {
			return nil, errOpen
		}
		nonce = make([]byte, 0, 12)
		nonce = append(nonce, a.iv...)
		nonce = append(nonce, ct[:8]...)
		ct = ct[8:]
	} else {
		nonce = a.xorNonce()
	}
	if len(ct) < a.aead.Overhead() {
		return nil, errOpen
	}
	plen := len(ct) - a.aead.Overhead()
	aad := make([]byte, 13)
	binary.BigEndian.PutUint64(aad, a.seq)
	aad[8] = r.hdr[0]
	aad[9], aad[10] = r.hdr[1], r.hdr[2]
	binary.BigEndian.PutUint16(aad[11:], uint16(plen))
	pt, err := a.aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, errOpen
	}
	a.seq++
	return pt, nil
}

func hkdfExpand(h func() hash.Hash, secret, info []byte, length int) []byte {
	var out, prev []byte
	for i := byte(1); len(out) < length; i++ {
		m := hmac.New(h, secret)
		m.Write(prev)
		m.Write(info)
		m.Write([]byte{i})
		prev = m.Sum(nil)
		out = append(out, prev...)
	}
	return out[:length]
}

func expandLabel(h func() hash.Hash, secret []byte, label string, ctx []byte, length int) []byte {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full)+len(ctx))
	info = append(info, byte(length>>8), byte(length), byte(len(full)))
	info = append(info, full...)
	info = append(info, byte(len(ctx)))
	info = append(info, ctx...)
	return hkdfExpand(h, secret, info, length)
}

type suite13 struct {
	keyLen int
	chacha bool
	hash   func() hash.Hash
}

var suites13 = map[uint16]suite13{
	0x1301: {16, false, sha256.New},
	0x1302: {32, false, sha512.New384},
	0x1303: {32, true, sha256.New},
}

func (s suite13) keys(secret []byte) *aeadState {
	if len(secret) == 0 {
		return nil
	}
	key := expandLabel(s.hash, secret, "key", nil, s.keyLen)
	iv := expandLabel(s.hash, secret, "iv", nil, 12)
	a, err := newAEAD(key, s.chacha)
	if err != nil {
		return nil
	}
	return &aeadState{aead: a, iv: iv}
}

type suite12 struct {
	keyLen int
	ivLen  int
	chacha bool
	hash   func() hash.Hash
}

var suites12 = map[uint16]suite12{
	0xC02F: {16, 4, false, sha256.New},    // ECDHE_RSA_AES_128_GCM_SHA256
	0xC02B: {16, 4, false, sha256.New},    // ECDHE_ECDSA_AES_128_GCM_SHA256
	0x009C: {16, 4, false, sha256.New},    // RSA_AES_128_GCM_SHA256
	0x009E: {16, 4, false, sha256.New},    // DHE_RSA_AES_128_GCM_SHA256
	0xC030: {32, 4, false, sha512.New384}, // ECDHE_RSA_AES_256_GCM_SHA384
	0xC02C: {32, 4, false, sha512.New384}, // ECDHE_ECDSA_AES_256_GCM_SHA384
	0x009D: {32, 4, false, sha512.New384}, // RSA_AES_256_GCM_SHA384
	0x009F: {32, 4, false, sha512.New384}, // DHE_RSA_AES_256_GCM_SHA384
	0xCCA8: {32, 12, true, sha256.New},    // ECDHE_RSA_CHACHA20_POLY1305
	0xCCA9: {32, 12, true, sha256.New},    // ECDHE_ECDSA_CHACHA20_POLY1305
	0xCCAA: {32, 12, true, sha256.New},    // DHE_RSA_CHACHA20_POLY1305
}

func prf12(h func() hash.Hash, secret []byte, label string, seed []byte, length int) []byte {
	ls := append([]byte(label), seed...)
	var out []byte
	a := ls
	for len(out) < length {
		m := hmac.New(h, secret)
		m.Write(a)
		a = m.Sum(nil)
		m = hmac.New(h, secret)
		m.Write(a)
		m.Write(ls)
		out = append(out, m.Sum(nil)...)
	}
	return out[:length]
}

func (s suite12) keys(master, clientRandom, serverRandom []byte) (c, sv *aeadState) {
	seed := append(append([]byte(nil), serverRandom...), clientRandom...)
	kb := prf12(s.hash, master, "key expansion", seed, 2*s.keyLen+2*s.ivLen)
	ck, sk := kb[:s.keyLen], kb[s.keyLen:2*s.keyLen]
	civ, siv := kb[2*s.keyLen:2*s.keyLen+s.ivLen], kb[2*s.keyLen+s.ivLen:]
	ca, err1 := newAEAD(ck, s.chacha)
	sa, err2 := newAEAD(sk, s.chacha)
	if err1 != nil || err2 != nil {
		return nil, nil
	}
	return &aeadState{aead: ca, iv: civ, explicit: !s.chacha}, &aeadState{aead: sa, iv: siv, explicit: !s.chacha}
}

// ---------------------------------------------------------------- session

func (s *Session) note(n string) {
	if s.Note == "" {
		s.Note = n
	}
}

func appendOut(out []Chunk, t time.Time, data []byte) []Chunk {
	if len(data) == 0 {
		return out
	}
	if n := len(out); n > 0 && out[n-1].T.Equal(t) {
		out[n-1].Data = append(out[n-1].Data, data...)
		return out
	}
	return append(out, Chunk{T: t, Data: append([]byte(nil), data...)})
}

// Decrypt parses both directions, finds the keys by the ClientHello random and
// decrypts application data. It never panics on malformed input; kl may be nil.
func Decrypt(client, server []Chunk, kl *KeyLog) (s *Session) {
	s = &Session{}
	defer func() {
		if r := recover(); r != nil {
			s.Note = fmt.Sprintf("internal error while decrypting: %v", r)
		}
	}()

	crecs, cerr := splitRecords(client)
	srecs, serr := splitRecords(server)

	// ClientHello: first handshake message from the client.
	var ch *clientHello
	{
		var hr hsReader
	loopC:
		for i := range crecs {
			if crecs[i].typ() != recHandshake {
				break
			}
			for _, m := range hr.feed(crecs[i].body) {
				if m.typ == hsClientHello {
					ch = parseClientHello(m.body)
				}
				break loopC
			}
		}
	}
	if ch != nil {
		s.SNI = ch.sni
		s.Offered = ch.offered
	}

	// ServerHello (skipping a HelloRetryRequest).
	var sh *serverHello
	{
		var hr hsReader
	loopS:
		for i := range srecs {
			switch srecs[i].typ() {
			case recCCS:
				continue
			case recHandshake:
			default:
				break loopS
			}
			for _, m := range hr.feed(srecs[i].body) {
				if m.typ != hsServerHello {
					continue
				}
				p := parseServerHello(m.body)
				if p == nil {
					break loopS
				}
				if p.hrr {
					continue
				}
				sh = p
				break loopS
			}
		}
	}
	if sh != nil {
		s.Version = tls.VersionName(sh.version)
		s.Cipher = tls.CipherSuiteName(sh.suite)
		s.ALPN = sh.alpn
	}

	switch {
	case ch == nil:
		s.note("no ClientHello in the capture")
	case sh == nil:
		s.note("no ServerHello in the capture")
	case sh.version == tls.VersionTLS13:
		s.decrypt13(crecs, srecs, ch, sh, kl)
	case sh.version == tls.VersionTLS12:
		s.decrypt12(crecs, srecs, ch, sh, kl)
	default:
		s.note(s.Version + " is not supported")
	}

	if s.Note == "" {
		// Report a truncated capture even when everything before it decrypted.
		if cerr != "" {
			s.note(cerr)
		} else if serr != "" {
			s.note(serr)
		}
	}
	return s
}

func (s *Session) decrypt13(crecs, srecs []record, ch *clientHello, sh *serverHello, kl *KeyLog) {
	st, ok := suites13[sh.suite]
	if !ok {
		s.note("cipher suite " + s.Cipher + " is not supported")
		return
	}
	sec := kl.lookup(ch.random)
	if sec == nil || (sec.cts0 == nil && sec.sts0 == nil) {
		s.note(noteNoKeys)
		return
	}
	var out []Chunk
	var n string
	if sec.cts0 != nil {
		out, n = s.dir13(crecs, st, sec.chs, sec.cts0, false)
		s.Client = out
		if n != "" {
			s.note(n)
		}
	} else {
		s.note(noteNoKeys)
	}
	if sec.sts0 != nil {
		out, n = s.dir13(srecs, st, sec.shs, sec.sts0, true)
		s.Server = out
		if n != "" {
			s.note(n)
		}
	} else {
		s.note(noteNoKeys)
	}
}

func (s *Session) dir13(recs []record, st suite13, hsSecret, appSecret []byte, isServer bool) ([]Chunk, string) {
	hs := st.keys(hsSecret)
	app := st.keys(appSecret)
	if app == nil {
		return nil, noteNoKeys
	}
	var out []Chunk
	var hr hsReader
	appPhase := false
	anyOK := false
	skipped := 0
	for i := range recs {
		r := &recs[i]
		if r.typ() != recAppData {
			continue // CCS, plaintext handshake / alerts
		}
		var pt []byte
		var inner byte
		var err error
		if !appPhase {
			if hs != nil {
				pt, inner, err = hs.open13(r)
				if err != nil {
					if !anyOK {
						skipped++ // e.g. 0-RTT early data
						continue
					}
					return out, noteFail
				}
				anyOK = true
				s.Decrypted = true
				if inner == recHandshake {
					for _, m := range hr.feed(pt) {
						switch m.typ {
						case hsEncExt:
							if isServer {
								if a := parseEncryptedExtensionsALPN(m.body); a != "" {
									s.ALPN = a
								}
							}
						case hsFinished:
							appPhase = true
						}
					}
					if appPhase {
						hr = hsReader{}
					}
				}
				continue
			}
			// No handshake keys: try the application keys directly.
			pt, inner, err = app.open13(r)
			if err != nil {
				skipped++
				continue
			}
			appPhase = true
		} else {
			pt, inner, err = app.open13(r)
			if err != nil {
				return out, noteFail
			}
		}
		anyOK = true
		s.Decrypted = true
		switch inner {
		case recAppData:
			out = appendOut(out, r.t, pt)
		case recHandshake:
			update := false
			for _, m := range hr.feed(pt) {
				if m.typ == hsKeyUpdate {
					update = true
				}
			}
			if update {
				appSecret = expandLabel(st.hash, appSecret, "traffic upd", nil, st.hash().Size())
				app = st.keys(appSecret)
				if app == nil {
					return out, noteFail
				}
			}
		}
	}
	if !appPhase && skipped > 0 {
		return out, noteFail
	}
	return out, ""
}

func (s *Session) decrypt12(crecs, srecs []record, ch *clientHello, sh *serverHello, kl *KeyLog) {
	st, ok := suites12[sh.suite]
	if !ok {
		s.note("cipher suite " + s.Cipher + " is not supported")
		return
	}
	sec := kl.lookup(ch.random)
	if sec == nil || sec.master == nil {
		s.note(noteNoKeys)
		return
	}
	ck, sk := st.keys(sec.master, ch.random, sh.random)
	if ck == nil {
		s.note(noteFail)
		return
	}
	var n string
	s.Client, n = s.dir12(crecs, ck)
	if n != "" {
		s.note(n)
	}
	s.Server, n = s.dir12(srecs, sk)
	if n != "" {
		s.note(n)
	}
}

func (s *Session) dir12(recs []record, a *aeadState) ([]Chunk, string) {
	var out []Chunk
	enc := false
	for i := range recs {
		r := &recs[i]
		if !enc {
			if r.typ() == recCCS {
				enc = true
				a.seq = 0
			}
			continue
		}
		if r.typ() == recCCS {
			continue
		}
		pt, err := a.open12(r)
		if err != nil {
			return out, noteFail
		}
		s.Decrypted = true
		switch r.typ() {
		case recAppData:
			out = appendOut(out, r.t, pt)
		case recHandshake:
			// Finished, or renegotiation (not followed).
		}
	}
	return out, ""
}
