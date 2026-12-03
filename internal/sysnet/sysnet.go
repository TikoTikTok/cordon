// Package sysnet applies host network state through the built-in Windows
// networking cmdlets (NetTCPIP, NetNat, NetSecurity). Every change is one
// PowerShell script so an apply is a single, atomic-ish, auditable step.
package sysnet

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

type Adapter struct {
	Name       string   `json:"name"`
	Desc       string   `json:"desc"`
	Index      int      `json:"index"`
	Status     string   `json:"status"`
	MAC        string   `json:"mac"`
	Speed      string   `json:"speed"`
	Virtual    bool     `json:"virtual"`
	IPs        []string `json:"ips"`
	DHCP       string   `json:"dhcp"`
	Forwarding string   `json:"forwarding"`
}

type Service struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

type Probe struct {
	Adapters []Adapter `json:"adapters"`
	Services []Service `json:"services"`
	HyperV   bool      `json:"hyperv"`
}

// WFRule is one inbound allow rule mirrored into Windows Firewall.
type WFRule struct {
	Name   string   `json:"name"`
	Proto  string   `json:"proto"` // TCP | UDP | ICMPv4 | Any
	Ports  []string `json:"ports"`
	Remote string   `json:"remote"` // CIDR or ""
}

// Plan is the complete desired host state for one network.
type Plan struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Alias    string   `json:"alias"`
	ManageIP bool     `json:"manageIP"`
	IP       string   `json:"ip"`
	Prefix   int      `json:"prefix"`
	Subnet   string   `json:"subnet"`
	Uplink   bool     `json:"uplink"`
	WFRules  []WFRule `json:"wfRules"`
}

func (p Plan) Key() string {
	b, _ := json.Marshal(p)
	return string(b)
}

type Sys struct {
	DryRun bool
	Log    func(level, msg string)
}

func (s *Sys) logf(level, format string, a ...any) {
	if s.Log != nil {
		s.Log(level, fmt.Sprintf(format, a...))
	}
}

// q quotes a value as a PowerShell single-quoted string literal.
func q(v string) string { return "'" + strings.ReplaceAll(v, "'", "''") + "'" }

func natName(id string) string { return "Cordon-" + id }
func wfGroup(id string) string { return "Cordon:" + id }

func runPS(script string, timeout time.Duration) (string, error) {
	full := "$ProgressPreference='SilentlyContinue'\n$ErrorActionPreference='Stop'\ntry {\n" + script +
		"\n} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }\nexit 0\n"
	u := utf16.Encode([]rune(full))
	raw := make([]byte, len(u)*2)
	for i, c := range u {
		raw[i*2], raw[i*2+1] = byte(c), byte(c>>8)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-OutputFormat", "Text", "-EncodedCommand", base64.StdEncoding.EncodeToString(raw))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if ctx.Err() != nil {
		return "", errors.New("PowerShell timed out")
	}
	if err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", errors.New(msg)
	}
	return out.String(), nil
}

const probeScript = `
$ad = @(Get-NetAdapter | ForEach-Object {
  $ips = @(Get-NetIPAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
  $ipif = Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
  [pscustomobject]@{ name="$($_.Name)"; desc="$($_.InterfaceDescription)"; index=[int]$_.ifIndex; status="$($_.Status)"; mac="$($_.MacAddress)"; speed="$($_.LinkSpeed)"; virtual=[bool]$_.Virtual; ips=$ips; dhcp="$($ipif.Dhcp)"; forwarding="$($ipif.Forwarding)" }
})
$sv = @(Get-Service -Name 'VMnetDHCP','VMware NAT Service','SharedAccess' -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ name="$($_.Name)"; status="$($_.Status)" } })
$hv = [bool](Get-Command New-VMSwitch -ErrorAction SilentlyContinue)
[pscustomobject]@{ adapters=$ad; services=$sv; hyperv=$hv } | ConvertTo-Json -Depth 5 -Compress
`

// Probe reads adapters and conflicting services. It never changes anything,
// so it also runs in dry-run mode.
func (s *Sys) Probe() (*Probe, error) {
	out, err := runPS(probeScript, 40*time.Second)
	if err != nil {
		return nil, err
	}
	p := &Probe{}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), p); err != nil {
		return nil, fmt.Errorf("adapter probe: %w", err)
	}
	for i := range p.Adapters {
		if p.Adapters[i].IPs == nil {
			p.Adapters[i].IPs = []string{}
		}
	}
	return p, nil
}

func (s *Sys) exec(what, script string) error {
	if s.DryRun {
		s.logf("info", "[dry-run] %s (no system change made)", what)
		return nil
	}
	if _, err := runPS(script, 90*time.Second); err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return nil
}

func uplinkOff(id, alias string) string {
	return fmt.Sprintf(`
try { Get-NetNat -Name %s -ErrorAction SilentlyContinue | Remove-NetNat -Confirm:$false } catch { }
Set-NetIPInterface -InterfaceAlias %s -AddressFamily IPv4 -Forwarding Disabled -ErrorAction SilentlyContinue
`, q(natName(id)), q(alias))
}

// Script renders the plan as PowerShell. Exposed for tests and auditing.
func (p Plan) Script() string {
	var b strings.Builder
	fmt.Fprintf(&b, "$alias = %s\n", q(p.Alias))
	b.WriteString("if (-not (Get-NetAdapter -Name $alias -ErrorAction SilentlyContinue)) { throw \"Adapter '$alias' was not found\" }\n")
	if p.ManageIP {
		fmt.Fprintf(&b, `
$ip = %s; $pl = %d; $mask = %s
# netsh is used on purpose: the NetTCPIP cmdlets refuse to switch an adapter
# to a static address while its link is down ("Inconsistent parameters
# PolicyStore PersistentStore and Dhcp Enabled").
$idx = (Get-NetAdapter -Name $alias).ifIndex
$dhcp = "$((Get-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue).Dhcp)"
$cur = @(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { "$($_.PrefixOrigin)" -ne 'WellKnown' })
if ($dhcp -ne 'Disabled' -or $cur.Count -ne 1 -or $cur[0].IPAddress -ne $ip -or $cur[0].PrefixLength -ne $pl) {
  $out = & netsh interface ipv4 set address name=$idx source=static address=$ip mask=$mask store=persistent 2>&1
  if ($LASTEXITCODE -ne 0) { throw "could not set $ip/$pl on '$alias': $("$out".Trim())" }
}
`, q(p.IP), p.Prefix, q(net.IP(net.CIDRMask(p.Prefix, 32)).String()))
	}
	if p.Uplink {
		fmt.Fprintf(&b, `
$nat = Get-NetNat -Name %[1]s -ErrorAction SilentlyContinue
if ($nat -and "$($nat.InternalIPInterfaceAddressPrefix)" -ne %[2]s) { $nat | Remove-NetNat -Confirm:$false; $nat = $null }
if (-not $nat) { New-NetNat -Name %[1]s -InternalIPInterfaceAddressPrefix %[2]s | Out-Null }
Set-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4 -Forwarding Enabled
`, q(natName(p.ID)), q(p.Subnet))
	} else {
		b.WriteString(uplinkOff(p.ID, p.Alias))
	}
	fmt.Fprintf(&b, "\n$grp = %s\nGet-NetFirewallRule -Group $grp -ErrorAction SilentlyContinue | Remove-NetFirewallRule\n", q(wfGroup(p.ID)))
	for _, r := range p.WFRules {
		fmt.Fprintf(&b, "New-NetFirewallRule -DisplayName %s -Group $grp -Direction Inbound -Action Allow -Profile Any -InterfaceAlias $alias -Protocol %s",
			q("Cordon "+p.Name+": "+r.Name), r.Proto)
		if len(r.Ports) > 0 {
			qs := make([]string, len(r.Ports))
			for i, x := range r.Ports {
				qs[i] = q(x)
			}
			fmt.Fprintf(&b, " -LocalPort @(%s)", strings.Join(qs, ","))
		}
		if r.Remote != "" {
			parts := strings.Split(r.Remote, ",")
			for i, x := range parts {
				parts[i] = q(x)
			}
			fmt.Fprintf(&b, " -RemoteAddress @(%s)", strings.Join(parts, ","))
		}
		b.WriteString(" | Out-Null\n")
	}
	return b.String()
}

func (s *Sys) Apply(p Plan) error {
	return s.exec("configure adapter "+p.Alias, p.Script())
}

// Teardown closes the uplink and removes our firewall rules. The address on
// the adapter is left in place.
func (s *Sys) Teardown(id, alias string) error {
	script := uplinkOff(id, alias) +
		fmt.Sprintf("Get-NetFirewallRule -Group %s -ErrorAction SilentlyContinue | Remove-NetFirewallRule\n", q(wfGroup(id)))
	return s.exec("tear down "+alias, script)
}

// Release removes our address and hands the adapter back to automatic (DHCP)
// configuration.
func (s *Sys) Release(alias, ip string) error {
	script := fmt.Sprintf(`
$a = Get-NetAdapter -Name %[1]s -ErrorAction SilentlyContinue
if ($a) {
  Remove-NetIPAddress -InterfaceIndex $a.ifIndex -IPAddress %[2]s -Confirm:$false -ErrorAction SilentlyContinue
  & netsh interface ipv4 set address name=$($a.ifIndex) source=dhcp store=persistent 2>&1 | Out-Null
}
`, q(alias), q(ip))
	return s.exec("release adapter "+alias, script)
}

// CreateSwitch makes a Hyper-V internal switch; its host adapter appears as
// "vEthernet (<name>)".
func (s *Sys) CreateSwitch(name string) error {
	return s.exec("create virtual switch "+name,
		fmt.Sprintf("New-VMSwitch -Name %s -SwitchType Internal | Out-Null\n", q(name)))
}

// IsElevated reports whether the process token is elevated.
func IsElevated() bool {
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return false
	}
	defer tok.Close()
	var elevated, n uint32
	const tokenElevation = 20
	if err := syscall.GetTokenInformation(tok, tokenElevation, (*byte)(unsafe.Pointer(&elevated)), 4, &n); err != nil {
		return false
	}
	return elevated != 0
}

// RelaunchElevated restarts this executable through the UAC prompt.
func RelaunchElevated(exe string, args []string) error {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = syscall.EscapeArg(a)
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	params, _ := syscall.UTF16PtrFromString(strings.Join(quoted, " "))
	r, _, err := syscall.NewLazyDLL("shell32.dll").NewProc("ShellExecuteW").Call(
		0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(file)), uintptr(unsafe.Pointer(params)), 0, 1)
	if r <= 32 {
		return fmt.Errorf("elevation was refused: %v", err)
	}
	return nil
}

// CaptureRule adds (or removes) the Windows Firewall rule that lets this
// program receive inbound packets for traffic capture. Without it Windows
// Firewall hides most incoming packets from a driverless capture.
func (s *Sys) CaptureRule(on bool, exe string) error {
	script := "Get-NetFirewallRule -Group 'Cordon:capture' -ErrorAction SilentlyContinue | Remove-NetFirewallRule\n"
	if on {
		script += fmt.Sprintf("New-NetFirewallRule -DisplayName 'Cordon traffic capture' -Group 'Cordon:capture' "+
			"-Description 'Lets Cordon see incoming packets on the Traffic page. Removed when Cordon exits.' "+
			"-Direction Inbound -Action Allow -Program %s -Profile Any | Out-Null\n", q(exe))
	}
	return s.exec("traffic capture firewall rule", script)
}
