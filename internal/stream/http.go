package stream

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/andybalholm/brotli"
	"golang.org/x/net/http2/hpack"
)

const maxBody = 8 << 20

type Header struct {
	Name  string `json:"n"`
	Value string `json:"v"`
}

// Message is one HTTP request or response.
type Message struct {
	Dir         string    `json:"dir"` // "request" or "response"
	T           time.Time `json:"t"`
	Version     string    `json:"version"`
	Stream      uint32    `json:"stream,omitempty"` // HTTP/2 stream id
	StartLine   string    `json:"start"`
	Method      string    `json:"method,omitempty"`
	Target      string    `json:"target,omitempty"`
	Status      int       `json:"status,omitempty"`
	Headers     []Header  `json:"headers"`
	WireLen     int       `json:"wireLen"` // body bytes as sent
	Encoding    string    `json:"encoding,omitempty"`
	ContentType string    `json:"contentType,omitempty"`
	Kind        string    `json:"kind"` // empty, json, xml, html, text, form, image, binary
	Body        []byte    `json:"body,omitempty"`
	Note        string    `json:"note,omitempty"`
}

// timeline maps byte offsets of a joined direction to capture times.
type timeline struct {
	off []int
	t   []time.Time
}

func newTimeline(cs []Chunk) timeline {
	var tl timeline
	n := 0
	for _, c := range cs {
		tl.off, tl.t = append(tl.off, n), append(tl.t, c.T)
		n += len(c.Data)
	}
	return tl
}

func (tl timeline) at(off int) time.Time {
	i := sort.SearchInts(tl.off, off+1) - 1
	if i < 0 {
		if len(tl.t) == 0 {
			return time.Time{}
		}
		i = 0
	}
	return tl.t[i]
}

const h2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// IsHTTP reports whether the client side starts like HTTP.
func IsHTTP(client []byte) bool {
	if strings.HasPrefix(string(client), h2Preface) {
		return true
	}
	for _, m := range []string{"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE ", "PROPFIND ", "NOTIFY ", "M-SEARCH "} {
		if strings.HasPrefix(string(client), m) {
			return true
		}
	}
	return false
}

// ParseHTTP decodes the HTTP/1.x or HTTP/2 messages of a connection, in
// time order. Messages may be cut short when bytes are missing.
func ParseHTTP(client, server []Chunk) []Message {
	cb, cgap, _ := Join(client, 64<<20)
	sb, sgap, _ := Join(server, 64<<20)
	var out []Message
	if strings.HasPrefix(string(cb), h2Preface) {
		out = append(parseH2(cb[len(h2Preface):], newTimeline(client), len(h2Preface), true),
			parseH2(skipH2ServerPreface(sb), newTimeline(server), 0, false)...)
		sort.SliceStable(out, func(i, j int) bool {
			if out[i].Stream != out[j].Stream {
				return out[i].Stream < out[j].Stream
			}
			return out[i].Dir == "request" && out[j].Dir != "request"
		})
	} else {
		reqs := parseH1(cb, newTimeline(client), true, nil)
		var heads []bool
		for _, r := range reqs {
			heads = append(heads, r.Method == "HEAD")
		}
		resps := parseH1(sb, newTimeline(server), false, heads)
		// Interleave request/response pairs (HTTP/1 answers in order).
		for i := 0; i < len(reqs) || i < len(resps); i++ {
			if i < len(reqs) {
				out = append(out, reqs[i])
			}
			if i < len(resps) {
				out = append(out, resps[i])
			}
		}
	}
	if cgap || sgap {
		for i := range out {
			if out[i].Note == "" {
				out[i].Note = "bytes are missing from the capture; some messages may be incomplete or absent"
				break
			}
		}
	}
	return out
}

func skipH2ServerPreface(b []byte) []byte { return b } // the server preface is a normal SETTINGS frame

func parseH1(b []byte, tl timeline, isReq bool, heads []bool) []Message {
	var out []Message
	pos := 0
	for pos < len(b) && len(out) < 2000 {
		end := bytes.Index(b[pos:], []byte("\r\n\r\n"))
		sep := 4
		if end < 0 {
			if e2 := bytes.Index(b[pos:], []byte("\n\n")); e2 >= 0 {
				end, sep = e2, 2
			} else {
				break
			}
		}
		head := string(b[pos : pos+end])
		lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
		m := Message{T: tl.at(pos), StartLine: lines[0], Dir: map[bool]string{true: "request", false: "response"}[isReq]}
		parts := strings.SplitN(lines[0], " ", 3)
		if isReq {
			if len(parts) < 3 || !strings.HasPrefix(parts[2], "HTTP/") {
				break
			}
			m.Method, m.Target, m.Version = parts[0], parts[1], parts[2]
		} else {
			if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/") {
				break
			}
			m.Version = parts[0]
			m.Status, _ = strconv.Atoi(parts[1])
		}
		for _, l := range lines[1:] {
			if k, v, ok := strings.Cut(l, ":"); ok {
				m.Headers = append(m.Headers, Header{strings.TrimSpace(k), strings.TrimSpace(v)})
			}
		}
		pos += end + sep
		hdr := func(n string) string {
			for _, h := range m.Headers {
				if strings.EqualFold(h.Name, n) {
					return h.Value
				}
			}
			return ""
		}
		var body []byte
		switch {
		case !isReq && (m.Status/100 == 1 || m.Status == 204 || m.Status == 304 || (len(out) < len(heads) && heads[len(out)])):
		case strings.Contains(strings.ToLower(hdr("Transfer-Encoding")), "chunked"):
			var n int
			var ok bool
			body, n, ok = dechunk(b[pos:])
			m.WireLen = n
			pos += n
			if !ok {
				m.Note = "chunked body is incomplete in the capture"
			}
		case hdr("Content-Length") != "":
			n, _ := strconv.Atoi(hdr("Content-Length"))
			if n < 0 {
				n = 0
			}
			if pos+n > len(b) {
				m.Note = fmt.Sprintf("body is incomplete in the capture (%d of %d bytes)", len(b)-pos, n)
				n = len(b) - pos
			}
			body, m.WireLen = b[pos:pos+n], n
			pos += n
		case !isReq:
			body, m.WireLen = b[pos:], len(b)-pos // until the connection closes
			pos = len(b)
		}
		finishBody(&m, body, hdr("Content-Type"), hdr("Content-Encoding"))
		out = append(out, m)
		if m.Method == "CONNECT" || m.Status == 101 {
			break
		}
	}
	return out
}

func dechunk(b []byte) (body []byte, used int, ok bool) {
	r := bufio.NewReader(bytes.NewReader(b))
	n := 0
	for {
		line, err := r.ReadString('\n')
		n += len(line)
		if err != nil {
			return body, n, false
		}
		sz, err := strconv.ParseInt(strings.TrimSpace(strings.SplitN(line, ";", 2)[0]), 16, 64)
		if err != nil || sz < 0 {
			return body, n, false
		}
		if sz == 0 {
			for { // trailers until an empty line
				l, err := r.ReadString('\n')
				n += len(l)
				if err != nil || strings.TrimSpace(l) == "" {
					return body, n, err == nil
				}
			}
		}
		chunk := make([]byte, sz)
		k, err := io.ReadFull(r, chunk)
		n += k
		if len(body) < maxBody {
			body = append(body, chunk[:k]...)
		}
		if err != nil {
			return body, n, false
		}
		crlf, _ := r.ReadString('\n')
		n += len(crlf)
	}
}

func finishBody(m *Message, body []byte, ctype, enc string) {
	m.ContentType = ctype
	if len(body) > maxBody {
		body = body[:maxBody]
		m.Note = strings.TrimSpace(m.Note + " body truncated to 8 MB for display")
	}
	enc = strings.ToLower(strings.TrimSpace(enc))
	if enc != "" && enc != "identity" && len(body) > 0 {
		m.Encoding = enc
		var r io.Reader
		switch enc {
		case "gzip", "x-gzip":
			if zr, err := gzip.NewReader(bytes.NewReader(body)); err == nil {
				r = zr
			}
		case "deflate":
			if zr, err := zlib.NewReader(bytes.NewReader(body)); err == nil {
				r = zr
			} else {
				r = flate.NewReader(bytes.NewReader(body))
			}
		case "br":
			r = brotli.NewReader(bytes.NewReader(body))
		}
		if r == nil {
			m.Note = strings.TrimSpace(m.Note + " content encoding " + enc + " is not decoded")
		} else {
			dec, err := io.ReadAll(io.LimitReader(r, maxBody))
			if len(dec) > 0 {
				body = dec
			}
			if err != nil && err != io.ErrUnexpectedEOF {
				m.Note = strings.TrimSpace(m.Note + " could not fully decode " + enc + ": " + err.Error())
			} else if err == io.ErrUnexpectedEOF {
				m.Note = strings.TrimSpace(m.Note + " compressed body is incomplete; showing what could be decoded")
			}
		}
	}
	m.Body = body
	m.Kind = kindOf(ctype, body)
}

func kindOf(ctype string, body []byte) string {
	if len(body) == 0 {
		return "empty"
	}
	mt, _, _ := mime.ParseMediaType(ctype)
	mt = strings.ToLower(mt)
	trim := bytes.TrimSpace(body)
	switch {
	case strings.Contains(mt, "json"):
		return "json"
	case strings.HasSuffix(mt, "/xml") || strings.HasSuffix(mt, "+xml"):
		return "xml"
	case mt == "text/html" || mt == "application/xhtml+xml":
		return "html"
	case mt == "application/x-www-form-urlencoded":
		return "form"
	case mt == "image/png" || mt == "image/jpeg" || mt == "image/gif" || mt == "image/webp" || mt == "image/bmp" || mt == "image/x-icon" || mt == "image/vnd.microsoft.icon":
		return "image"
	}
	if len(trim) > 0 && (trim[0] == '{' || trim[0] == '[') && json.Valid(trim) {
		return "json"
	}
	if bytes.HasPrefix(trim, []byte("<?xml")) {
		return "xml"
	}
	if bytes.HasPrefix(bytes.ToLower(trim[:min(len(trim), 15)]), []byte("<!doctype html")) || bytes.HasPrefix(bytes.ToLower(trim[:min(len(trim), 6)]), []byte("<html")) {
		return "html"
	}
	if strings.HasPrefix(mt, "text/") || strings.Contains(mt, "javascript") || strings.Contains(mt, "ecmascript") || mt == "application/csv" {
		return "text"
	}
	if utf8.Valid(body[:min(len(body), 4096)]) && printable(body[:min(len(body), 4096)]) {
		if len(trim) > 0 && trim[0] == '<' {
			return "xml"
		}
		return "text"
	}
	return "binary"
}

func printable(b []byte) bool {
	bad := 0
	for _, c := range b {
		if c < 9 || (c > 13 && c < 32) || c == 127 {
			bad++
		}
	}
	return bad*20 < len(b)
}

/* ---------- HTTP/2 ---------- */

type h2stream struct {
	msg      *Message
	body     []byte
	ended    bool
	ctype    string
	encoding string
}

func parseH2(b []byte, tl timeline, base int, isClient bool) []Message {
	dec := hpack.NewDecoder(4096, nil)
	dec.SetMaxStringLength(1 << 20)
	streams := map[uint32]*h2stream{}
	var order []uint32
	var block []byte
	var blockStream uint32
	var blockEnd bool
	var blockT time.Time
	pos := 0
	finishHeaders := func() {
		fields, err := dec.DecodeFull(block)
		block = block[:0]
		st := streams[blockStream]
		if st == nil {
			st = &h2stream{}
			streams[blockStream] = st
			order = append(order, blockStream)
		}
		if st.msg == nil {
			m := &Message{T: blockT, Version: "HTTP/2", Stream: blockStream, Dir: map[bool]string{true: "request", false: "response"}[isClient]}
			st.msg = m
		}
		m := st.msg
		if err != nil {
			m.Note = "header block could not be decoded: " + err.Error()
		}
		for _, hf := range fields {
			switch hf.Name {
			case ":method":
				m.Method = hf.Value
			case ":path":
				m.Target = hf.Value
			case ":status":
				m.Status, _ = strconv.Atoi(hf.Value)
			case "content-type":
				st.ctype = hf.Value
			case "content-encoding":
				st.encoding = hf.Value
			}
			m.Headers = append(m.Headers, Header{hf.Name, hf.Value})
		}
		if blockEnd {
			st.ended = true
		}
	}
	for pos+9 <= len(b) {
		n := int(b[pos])<<16 | int(b[pos+1])<<8 | int(b[pos+2])
		typ, flags := b[pos+3], b[pos+4]
		sid := binary.BigEndian.Uint32(b[pos+5:]) & 0x7FFFFFFF
		if pos+9+n > len(b) {
			break
		}
		payload := b[pos+9 : pos+9+n]
		t := tl.at(base + pos)
		if flags&0x08 != 0 && (typ == 0 || typ == 1) && len(payload) > 0 { // PADDED
			pad := int(payload[0])
			if 1+pad > len(payload) {
				break
			}
			payload = payload[1 : len(payload)-pad]
		}
		switch typ {
		case 0: // DATA
			st := streams[sid]
			if st == nil {
				st = &h2stream{msg: &Message{T: t, Version: "HTTP/2", Stream: sid, Dir: map[bool]string{true: "request", false: "response"}[isClient]}}
				streams[sid] = st
				order = append(order, sid)
			}
			if len(st.body) < maxBody {
				st.body = append(st.body, payload...)
			}
			st.msg.WireLen += len(payload)
		case 1, 9: // HEADERS, CONTINUATION
			if typ == 1 {
				if flags&0x20 != 0 && len(payload) >= 5 { // PRIORITY
					payload = payload[5:]
				}
				blockStream, blockEnd, blockT = sid, flags&0x01 != 0, t
			}
			block = append(block, payload...)
			if flags&0x04 != 0 { // END_HEADERS
				finishHeaders()
			}
		case 5: // PUSH_PROMISE: decode to keep the table in sync
			if len(payload) >= 4 {
				_, _ = dec.DecodeFull(payload[4:])
			}
		}
		pos += 9 + n
	}
	var out []Message
	for _, sid := range order {
		st := streams[sid]
		m := *st.msg
		if m.Dir == "request" {
			m.StartLine = strings.TrimSpace(m.Method + " " + m.Target + " HTTP/2")
		} else {
			m.StartLine = fmt.Sprintf("HTTP/2 %d", m.Status)
		}
		finishBody(&m, st.body, st.ctype, st.encoding)
		out = append(out, m)
	}
	return out
}
