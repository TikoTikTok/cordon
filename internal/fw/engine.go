package fw

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"cordon/internal/model"
)

// WinDivert 2.x user-mode API (https://reqrypt.org/windivert-doc.html).
const (
	layerNetwork        = 0
	layerNetworkForward = 1
	shutdownBoth        = 3
	addrSize            = 80 // sizeof(WINDIVERT_ADDRESS)
	outboundBit         = 1 << 17

	errNoData             = syscall.Errno(232)
	errInsufficientBuffer = syscall.Errno(122)
)

var (
	loadMu    sync.Mutex
	dll       *syscall.DLL
	dllPath   string
	pOpen     *syscall.Proc
	pRecv     *syscall.Proc
	pSend     *syscall.Proc
	pShutdown *syscall.Proc
	pClose    *syscall.Proc
)

// Load looks for WinDivert.dll (with WinDivert64.sys beside it) in dirs.
func Load(dirs ...string) error {
	loadMu.Lock()
	defer loadMu.Unlock()
	if dll != nil {
		return nil
	}
	for _, d := range dirs {
		p := filepath.Join(d, "WinDivert.dll")
		if _, err := os.Stat(p); err != nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(d, "WinDivert64.sys")); err != nil {
			return fmt.Errorf("found %s but WinDivert64.sys is missing beside it", p)
		}
		l, err := syscall.LoadDLL(p)
		if err != nil {
			return fmt.Errorf("cannot load %s: %w", p, err)
		}
		procs := map[string]**syscall.Proc{"WinDivertOpen": &pOpen, "WinDivertRecv": &pRecv, "WinDivertSend": &pSend,
			"WinDivertShutdown": &pShutdown, "WinDivertClose": &pClose}
		for name, dst := range procs {
			if *dst, err = l.FindProc(name); err != nil {
				return fmt.Errorf("%s is not WinDivert 2.x: %w", p, err)
			}
		}
		dll, dllPath = l, p
		return nil
	}
	return errors.New("WinDivert.dll not found (run scripts\\get-windivert.ps1)")
}

// Available reports whether the packet engine can be started.
func Available() (bool, string) {
	loadMu.Lock()
	defer loadMu.Unlock()
	if dll == nil {
		return false, "WinDivert is not installed"
	}
	return true, dllPath
}

func openHandle(filter string, layer int) (syscall.Handle, error) {
	f, err := syscall.BytePtrFromString(filter)
	if err != nil {
		return 0, err
	}
	r, _, e := pOpen.Call(uintptr(unsafe.Pointer(f)), uintptr(layer), 0, 0)
	if r == ^uintptr(0) {
		switch e {
		case syscall.Errno(5):
			return 0, errors.New("access denied: Cordon must run as administrator")
		case syscall.Errno(2):
			return 0, errors.New("WinDivert64.sys driver file not found")
		case syscall.Errno(577):
			return 0, errors.New("Windows rejected the WinDivert driver signature")
		case syscall.Errno(1275):
			return 0, errors.New("the WinDivert driver is blocked by system policy (HVCI / driver blocklist)")
		case syscall.Errno(87):
			return 0, fmt.Errorf("WinDivert rejected the packet filter %q", filter)
		}
		return 0, fmt.Errorf("WinDivertOpen failed: %v", e)
	}
	return syscall.Handle(r), nil
}

// Engine intercepts every IPv4 packet that involves the network's subnet and
// reinjects only what the filter allows.
type Engine struct {
	Filter  *Filter
	bcast   netip.Addr
	handles []syscall.Handle
	wg      sync.WaitGroup
	stop    atomic.Bool
	errs    atomic.Uint64
	local   atomic.Pointer[map[netip.Addr]bool]
	tap     atomic.Pointer[func(raw []byte, allowed bool)]
}

// SetTap registers an observer that sees every intercepted packet together
// with its verdict. The slice is only valid during the call.
func (e *Engine) SetTap(f func(raw []byte, allowed bool)) { e.tap.Store(&f) }

func subnetExpr(p netip.Prefix) string {
	lo, hi := p.Masked().Addr(), model.LastAddr(p)
	return fmt.Sprintf("((ip.SrcAddr >= %s and ip.SrcAddr <= %s) or (ip.DstAddr >= %s and ip.DstAddr <= %s))", lo, hi, lo, hi)
}

// Filters returns the WinDivert filter strings for a subnet. DHCP is left
// alone so address assignment never depends on the rule set.
func Filters(p netip.Prefix) (network, forward string) {
	s := subnetExpr(p)
	return "ip and !loopback and " + s + " and !(udp and (udp.DstPort == 67 or udp.DstPort == 68))", "ip and " + s
}

func Start(f *Filter, subnet netip.Prefix) (*Engine, error) {
	if ok, why := Available(); !ok {
		return nil, errors.New(why)
	}
	e := &Engine{Filter: f, bcast: model.LastAddr(subnet)}
	e.refreshLocal()
	nf, ff := Filters(subnet)
	for _, spec := range []struct {
		filter string
		layer  int
	}{{nf, layerNetwork}, {ff, layerNetworkForward}} {
		h, err := openHandle(spec.filter, spec.layer)
		if err != nil {
			e.Stop()
			return nil, err
		}
		e.handles = append(e.handles, h)
		e.wg.Add(1)
		go e.loop(h, spec.layer)
	}
	go func() {
		for !e.stop.Load() {
			time.Sleep(15 * time.Second)
			e.refreshLocal()
		}
	}()
	return e, nil
}

func (e *Engine) refreshLocal() {
	m := map[netip.Addr]bool{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(ipn.IP.To4()); ok {
					m[ip] = true
				}
			}
		}
	}
	e.local.Store(&m)
}

// classify picks the chain for a packet seen at the NETWORK layer.
func (e *Engine) classify(p Packet, outbound bool) Chain {
	local := *e.local.Load()
	if outbound {
		if local[p.Src] {
			return Output
		}
		return Forward
	}
	if local[p.Dst] || p.Dst.IsMulticast() || p.Dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}) ||
		p.Dst == e.bcast {
		return Input
	}
	return Forward
}

func (e *Engine) loop(h syscall.Handle, layer int) {
	defer e.wg.Done()
	buf := make([]byte, 0xFFFF+64)
	var addr [addrSize]byte
	for {
		var n uint32
		r, _, err := pRecv.Call(uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)),
			uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&addr[0])))
		if r == 0 {
			if e.stop.Load() || err == errNoData {
				return
			}
			if err != errInsufficientBuffer {
				e.errs.Add(1)
				time.Sleep(5 * time.Millisecond)
			}
			continue
		}
		p, ok := Parse(buf[:n])
		if !ok {
			continue // not IPv4: drop
		}
		chain := Forward
		if layer == layerNetwork {
			chain = e.classify(p, binary.LittleEndian.Uint32(addr[8:12])&outboundBit != 0)
		}
		allow := e.Filter.Decide(chain, p, time.Now()).Allow
		if t := e.tap.Load(); t != nil {
			(*t)(buf[:n], allow)
		}
		if allow {
			pSend.Call(uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(n), 0, uintptr(unsafe.Pointer(&addr[0])))
		}
	}
}

func (e *Engine) Errors() uint64 { return e.errs.Load() }

func (e *Engine) Stop() {
	if e.stop.Swap(true) {
		return
	}
	for _, h := range e.handles {
		pShutdown.Call(uintptr(h), shutdownBoth)
	}
	e.wg.Wait()
	for _, h := range e.handles {
		pClose.Call(uintptr(h))
	}
}
