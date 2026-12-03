package traffic

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"net/netip"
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
