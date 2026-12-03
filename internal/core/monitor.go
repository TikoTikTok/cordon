package core

import (
	"errors"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"cordon/internal/traffic"
)

// A monitor watches the traffic of any adapter of this PC, independent of the
// Cordon networks. It only observes; it never changes the adapter.
type monitor struct {
	rec  *traffic.Recorder
	sn   *traffic.Sniffer
	sim  chan struct{}
	addr netip.Prefix
	last time.Time
}

var capRule sync.Once

// captureRule makes sure, once per run, that Windows Firewall lets this
// program see inbound packets. It is removed again in Shutdown.
func (m *Manager) captureRule() {
	capRule.Do(func() {
		if m.DryRun {
			return
		}
		exe, err := os.Executable()
		if err == nil {
			err = m.sys.CaptureRule(true, exe)
		}
		if err != nil {
			m.Log("warn", "traffic", "", "could not add the capture firewall rule, incoming packets may be missing: "+err.Error())
			return
		}
		m.capRuleOn.Store(true)
		m.Log("info", "traffic", "", "added Windows Firewall rule \"Cordon traffic capture\" so incoming packets are visible")
	})
}

var monMu sync.Mutex
var monitors = map[string]*monitor{}

func (mo *monitor) stop() {
	if mo.sn != nil {
		mo.sn.Stop()
	}
	if mo.sim != nil {
		close(mo.sim)
	}
	mo.rec.Stop()
}

// adapterAddr returns the first usable IPv4 address of an adapter.
func (m *Manager) adapterAddr(name string) (netip.Prefix, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, a := range m.probe.Adapters {
		if a.Name != name {
			continue
		}
		if a.Status != "Up" {
			return netip.Prefix{}, errors.New("adapter \"" + name + "\" has no link (" + a.Status + "): there is nothing to watch until something is connected to it")
		}
		for _, s := range a.IPs {
			if p, err := netip.ParsePrefix(s); err == nil && !strings.HasPrefix(s, "169.254.") {
				return p, nil
			}
		}
		return netip.Prefix{}, errors.New("adapter \"" + name + "\" has no IPv4 address")
	}
	return netip.Prefix{}, errors.New("adapter \"" + name + "\" was not found")
}

// watch returns the recorder for an adapter, starting it on first use.
func (m *Manager) watch(name string) (*traffic.Recorder, error) {
	addr, err := m.adapterAddr(name)
	monMu.Lock()
	defer monMu.Unlock()
	mo := monitors[name]
	if err != nil {
		if mo != nil {
			mo.stop()
			delete(monitors, name)
		}
		return nil, err
	}
	if mo != nil && mo.addr == addr {
		mo.last = time.Now()
		return mo.rec, nil
	}
	if mo != nil {
		mo.stop()
	}
	// No host exclusion: this PC is the main talker on its own adapters.
	rec := traffic.New(addr.Masked(), netip.Addr{})
	rec.Start()
	mo = &monitor{rec: rec, addr: addr, last: time.Now()}
	if m.DryRun {
		mo.sim = make(chan struct{})
		go traffic.Simulate(rec, func() []netip.Addr { return nil }, mo.sim)
		rec.SetSource("simulated", "Dry-run mode: this traffic is made up so the page can be explored. It is not real.")
	} else if sn, err := m.sniff(addr.Addr(), func(raw []byte) { rec.LearnDNS(raw); rec.Observe(raw, true) }); err != nil {
		rec.SetSource("none", "Traffic capture could not start: "+err.Error())
		m.Log("warn", "traffic", "", "capture on "+name+" could not start: "+err.Error())
	} else {
		mo.sn = sn
		rec.SetSource("sniffer", "Watching adapter \""+name+"\" ("+addr.String()+"). Read-only: nothing on this adapter is changed or filtered.")
		m.Log("ok", "traffic", "", "watching adapter "+name+" on "+addr.Addr().String())
	}
	monitors[name] = mo
	return rec, nil
}

// reapMonitors stops adapter monitors nobody has looked at for a while,
// unless they are recording.
func reapMonitors() {
	monMu.Lock()
	defer monMu.Unlock()
	for name, mo := range monitors {
		if time.Since(mo.last) > 45*time.Second && !mo.rec.Snapshot().Capture.Active {
			mo.stop()
			delete(monitors, name)
		}
	}
}

func stopMonitors() {
	monMu.Lock()
	defer monMu.Unlock()
	for name, mo := range monitors {
		mo.stop()
		delete(monitors, name)
	}
}

func (m *Manager) sniff(bind netip.Addr, observe func(raw []byte)) (*traffic.Sniffer, error) {
	m.captureRule()
	return traffic.StartSniffer(bind, observe)
}
