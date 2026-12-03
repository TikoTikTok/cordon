// Package tlsdec decrypts captured TLS connections using secrets from an
// NSS key log (SSLKEYLOGFILE format).
package tlsdec

import (
	"bufio"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
)

type secrets struct {
	master []byte // TLS 1.2 master secret (CLIENT_RANDOM)
	chs    []byte // CLIENT_HANDSHAKE_TRAFFIC_SECRET
	shs    []byte // SERVER_HANDSHAKE_TRAFFIC_SECRET
	cts0   []byte // CLIENT_TRAFFIC_SECRET_0
	sts0   []byte // SERVER_TRAFFIC_SECRET_0
}

// KeyLog holds secrets read from an NSS key log, indexed by client random.
type KeyLog struct {
	m map[[32]byte]*secrets
}

// ParseKeyLog reads NSS key log lines: CLIENT_RANDOM (TLS 1.2 master secret),
// CLIENT_HANDSHAKE_TRAFFIC_SECRET, SERVER_HANDSHAKE_TRAFFIC_SECRET,
// CLIENT_TRAFFIC_SECRET_0, SERVER_TRAFFIC_SECRET_0 (TLS 1.3). Ignore other labels, comments, bad lines.
func ParseKeyLog(r io.Reader) *KeyLog {
	k := &KeyLog{m: map[[32]byte]*secrets{}}
	if r == nil {
		return k
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		k.addLine(sc.Text())
	}
	return k
}

func (k *KeyLog) addLine(line string) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' {
		return
	}
	f := strings.Fields(line)
	if len(f) != 3 {
		return
	}
	cr, err := hex.DecodeString(f[1])
	if err != nil || len(cr) != 32 {
		return
	}
	sec, err := hex.DecodeString(f[2])
	if err != nil || len(sec) == 0 || len(sec) > 128 {
		return
	}
	var key [32]byte
	copy(key[:], cr)
	s := k.m[key]
	if s == nil {
		s = &secrets{}
	}
	switch f[0] {
	case "CLIENT_RANDOM":
		if len(sec) != 48 {
			return
		}
		s.master = sec
	case "CLIENT_HANDSHAKE_TRAFFIC_SECRET":
		s.chs = sec
	case "SERVER_HANDSHAKE_TRAFFIC_SECRET":
		s.shs = sec
	case "CLIENT_TRAFFIC_SECRET_0":
		s.cts0 = sec
	case "SERVER_TRAFFIC_SECRET_0":
		s.sts0 = sec
	default:
		return
	}
	k.m[key] = s
}

// LoadKeyLog reads a key log file. A missing file returns an empty KeyLog and nil error.
func LoadKeyLog(path string) (*KeyLog, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return ParseKeyLog(nil), nil
		}
		return ParseKeyLog(nil), err
	}
	defer f.Close()
	return ParseKeyLog(f), nil
}

// Len is the number of client randoms known.
func (k *KeyLog) Len() int {
	if k == nil {
		return 0
	}
	return len(k.m)
}

func (k *KeyLog) lookup(random []byte) *secrets {
	if k == nil || len(random) != 32 {
		return nil
	}
	var key [32]byte
	copy(key[:], random)
	return k.m[key]
}
