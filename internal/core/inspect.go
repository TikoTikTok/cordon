package core

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows/registry"

	"cordon/internal/dissect"
	"cordon/internal/stream"
	"cordon/internal/tlsdec"
)

type PacketDetail struct {
	ID      uint64         `json:"id"`
	T       time.Time      `json:"t"`
	Dir     string         `json:"dir"`
	Allowed bool           `json:"allowed"`
	Len     int            `json:"len"`
	Dissect dissect.Result `json:"dissect"`
	Raw     []byte         `json:"raw"`
}

// Packet returns the full decode of one stored packet.
func (m *Manager) Packet(id, adapter string, pid uint64) (*PacketDetail, error) {
	rec, _, err := m.recFor(id, adapter)
	if err != nil {
		return nil, err
	}
	p, ok := rec.Raw(pid)
	if !ok {
		return nil, errors.New("this packet is no longer stored (only the most recent 64 MB of packets are kept)")
	}
	return &PacketDetail{ID: p.ID, T: p.T, Dir: dirName(p.Up), Allowed: p.Allowed, Len: len(p.Data), Dissect: dissect.Dissect(p.Data), Raw: p.Data}, nil
}

func dirName(up bool) string {
	if up {
		return "up"
	}
	return "down"
}

type Piece struct {
	Dir  string    `json:"dir"` // "client" or "server"
	T    time.Time `json:"t"`
	Data []byte    `json:"data"`
	Gap  bool      `json:"gap,omitempty"`
}

type PacketRow struct {
	ID      uint64    `json:"id"`
	T       time.Time `json:"t"`
	FromCli bool      `json:"fromClient"`
	Len     int       `json:"len"`
	Allowed bool      `json:"allowed"`
	App     string    `json:"app"`
	Info    string    `json:"info"`
}

type TLSView struct {
	Version   string   `json:"version"`
	Cipher    string   `json:"cipher"`
	SNI       string   `json:"sni"`
	ALPN      string   `json:"alpn"`
	Offered   []string `json:"offered"`
	Decrypted bool     `json:"decrypted"`
	Note      string   `json:"note"`
}

type Conversation struct {
	Conn          *stream.Conn     `json:"conn"`
	Truncated     bool             `json:"truncated"`
	TLS           *TLSView         `json:"tls,omitempty"`
	HTTP          []stream.Message `json:"http"`
	Transcript    []Piece          `json:"transcript"`
	TranscriptCut bool             `json:"transcriptCut"`
	Packets       []PacketRow      `json:"packets"`
	KeyLog        KeyLogState      `json:"keylog"`
}

const maxTranscript = 1 << 20

// Conversation rebuilds the connection a packet belongs to and decodes it.
func (m *Manager) Conversation(id, adapter string, pid uint64) (*Conversation, error) {
	rec, _, err := m.recFor(id, adapter)
	if err != nil {
		return nil, err
	}
	pkts, truncated := rec.Conversation(pid)
	if len(pkts) == 0 {
		return nil, errors.New("this packet is no longer stored (only the most recent 64 MB of packets are kept)")
	}
	segs := make([]stream.Seg, len(pkts))
	for i, p := range pkts {
		segs[i] = stream.Seg{T: p.T, Raw: p.Data}
	}
	c := stream.Build(segs)
	out := &Conversation{Conn: c, Truncated: truncated, HTTP: []stream.Message{}, Transcript: []Piece{}, KeyLog: m.KeyLogState()}
	for i, p := range pkts {
		if i >= 3000 {
			break
		}
		d := dissect.Dissect(p.Data)
		src := ""
		if len(p.Data) >= 20 {
			src = srcPort(p.Data)
		}
		out.Packets = append(out.Packets, PacketRow{ID: p.ID, T: p.T, FromCli: src == c.Client, Len: len(p.Data), Allowed: p.Allowed, App: d.Proto, Info: d.Info})
	}
	cd, sd := c.ClientData, c.ServerData
	cb, _, _ := stream.Join(cd, 64)
	sb, _, _ := stream.Join(sd, 64)
	if c.Proto == "TCP" && (isTLSStart(cb) || isTLSStart(sb)) {
		kl := m.keyLog()
		s := tlsdec.Decrypt(toTLS(cd), toTLS(sd), kl)
		out.TLS = &TLSView{Version: s.Version, Cipher: s.Cipher, SNI: s.SNI, ALPN: s.ALPN, Offered: s.Offered, Decrypted: s.Decrypted, Note: s.Note}
		if out.TLS.Offered == nil {
			out.TLS.Offered = []string{}
		}
		if s.Decrypted {
			cd, sd = fromTLS(s.Client), fromTLS(s.Server)
		}
	}
	if c.Proto == "TCP" && (out.TLS == nil || out.TLS.Decrypted) {
		if b, _, _ := stream.Join(cd, 64); stream.IsHTTP(b) {
			out.HTTP = stream.ParseHTTP(cd, sd)
		}
	}
	out.Transcript, out.TranscriptCut = transcript(cd, sd, c.Proto == "UDP")
	return out, nil
}

func srcPort(raw []byte) string {
	ihl := int(raw[0]&0x0F) * 4
	if len(raw) < ihl+4 {
		return ""
	}
	ip := [4]byte(raw[12:16])
	return addrPort(ip, uint16(raw[ihl])<<8|uint16(raw[ihl+1]))
}

func isTLSStart(b []byte) bool {
	return len(b) >= 3 && b[0] == 0x16 && b[1] == 3 && b[2] <= 4
}

func toTLS(cs []stream.Chunk) []tlsdec.Chunk {
	out := make([]tlsdec.Chunk, len(cs))
	for i, c := range cs {
		out[i] = tlsdec.Chunk(c)
	}
	return out
}

func fromTLS(cs []tlsdec.Chunk) []stream.Chunk {
	out := make([]stream.Chunk, len(cs))
	for i, c := range cs {
		out[i] = stream.Chunk(c)
	}
	return out
}

// transcript interleaves both directions by time, merging consecutive
// pieces from the same side (except for UDP, where datagrams stay apart).
func transcript(cd, sd []stream.Chunk, udp bool) ([]Piece, bool) {
	var all []Piece
	for _, c := range cd {
		all = append(all, Piece{Dir: "client", T: c.T, Data: c.Data, Gap: c.Gap})
	}
	for _, c := range sd {
		all = append(all, Piece{Dir: "server", T: c.T, Data: c.Data, Gap: c.Gap})
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].T.Before(all[j].T) })
	var out []Piece
	total := 0
	for _, p := range all {
		if total+len(p.Data) > maxTranscript {
			if rest := maxTranscript - total; rest > 0 {
				p.Data = p.Data[:rest]
				out = append(out, p)
			}
			return out, true
		}
		total += len(p.Data)
		if n := len(out); !udp && n > 0 && out[n-1].Dir == p.Dir && !p.Gap {
			out[n-1].Data = append(append([]byte(nil), out[n-1].Data...), p.Data...)
			continue
		}
		out = append(out, p)
	}
	return out, false
}

/* ---------- HTTPS session keys ---------- */

type KeyLogState struct {
	Enabled bool   `json:"enabled"` // browsers are told to write keys to Path
	Path    string `json:"path"`
	Other   string `json:"other,omitempty"` // SSLKEYLOGFILE points somewhere else
	Keys    int    `json:"keys"`            // connections with keys
	Size    int64  `json:"size"`
}

func keyLogPath() string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "Cordon", "tls-keys.log")
}

func userKeyLogVar() string {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Environment`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, _ := k.GetStringValue("SSLKEYLOGFILE")
	return v
}

var klCache struct {
	sync.Mutex
	key string
	kl  *tlsdec.KeyLog
}

// keyLog reads the session keys browsers wrote, re-reading only on change.
func (m *Manager) keyLog() *tlsdec.KeyLog {
	path := userKeyLogVar()
	if path == "" {
		path = keyLogPath()
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil
	}
	key := path + "|" + st.ModTime().String() + "|" + strconv.FormatInt(st.Size(), 10)
	klCache.Lock()
	defer klCache.Unlock()
	if klCache.key != key || klCache.kl == nil {
		kl, err := tlsdec.LoadKeyLog(path)
		if err != nil {
			return nil
		}
		klCache.key, klCache.kl = key, kl
	}
	return klCache.kl
}

func (m *Manager) KeyLogState() KeyLogState {
	s := KeyLogState{Path: keyLogPath()}
	v := userKeyLogVar()
	s.Enabled = v != "" && strings.EqualFold(filepath.Clean(v), filepath.Clean(s.Path))
	if v != "" && !s.Enabled {
		s.Other = v
	}
	read := s.Path
	if s.Other != "" {
		read = s.Other
	}
	if st, err := os.Stat(read); err == nil {
		s.Size = st.Size()
	}
	if kl := m.keyLog(); kl != nil {
		s.Keys = kl.Len()
	}
	return s
}

// SetKeyLog tells browsers of this Windows user to write TLS session keys to
// Cordon's key file (the SSLKEYLOGFILE variable), or undoes that and deletes
// the file. Browsers pick it up when restarted.
func (m *Manager) SetKeyLog(on bool) error {
	if m.DryRun {
		return errors.New("dry-run mode: the browser key setting is not changed")
	}
	path := keyLogPath()
	k, err := registry.OpenKey(registry.CURRENT_USER, `Environment`, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if on {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		if err := k.SetStringValue("SSLKEYLOGFILE", path); err != nil {
			return err
		}
		m.Log("warn", "traffic", "", "HTTPS session keys: browsers of this user now write TLS keys to "+path+" (takes effect after a browser restart)")
	} else {
		if v, _, _ := k.GetStringValue("SSLKEYLOGFILE"); strings.EqualFold(filepath.Clean(v), filepath.Clean(path)) {
			if err := k.DeleteValue("SSLKEYLOGFILE"); err != nil {
				return err
			}
		}
		_ = os.Remove(path)
		klCache.Lock()
		klCache.key, klCache.kl = "", nil
		klCache.Unlock()
		m.Log("ok", "traffic", "", "HTTPS session keys: turned off and the key file deleted (restart browsers to stop them writing keys)")
	}
	broadcastEnvChange()
	return nil
}

func broadcastEnvChange() {
	user32 := syscall.NewLazyDLL("user32.dll")
	send := user32.NewProc("SendMessageTimeoutW")
	env, _ := syscall.UTF16PtrFromString("Environment")
	var res uintptr
	const hwndBroadcast, wmSettingChange, smtoAbortIfHung = 0xFFFF, 0x001A, 0x0002
	send.Call(hwndBroadcast, wmSettingChange, 0, uintptr(unsafe.Pointer(env)), smtoAbortIfHung, 3000, uintptr(unsafe.Pointer(&res)))
}

func addrPort(ip [4]byte, port uint16) string {
	return netip.AddrPortFrom(netip.AddrFrom4(ip), port).String()
}
