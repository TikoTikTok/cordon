package sysnet

import (
	"os"
	"strings"
	"testing"
)

func samplePlan(uplink bool) Plan {
	return Plan{ID: "ab12", Name: "Lab's net", Alias: "VMware Network Adapter VMnet1", ManageIP: true, IP: "10.77.0.1", Prefix: 24,
		Subnet: "10.77.0.0/24", Uplink: uplink, WFRules: []WFRule{
			{Name: "DHCP server", Proto: "UDP", Ports: []string{"67"}},
			{Name: "DNS to host", Proto: "TCP", Ports: []string{"53", "8000-8100"}, Remote: "10.77.0.0/24,192.168.5.0/24"},
			{Name: "Ping host", Proto: "ICMPv4"},
		}}
}

func TestPlanScript(t *testing.T) {
	closed, open := samplePlan(false).Script(), samplePlan(true).Script()
	if strings.Contains(closed, "New-NetNat") || !strings.Contains(closed, "Remove-NetNat") || !strings.Contains(closed, "-Forwarding Disabled") {
		t.Fatal("a closed uplink must remove NAT and disable forwarding")
	}
	if !strings.Contains(open, "New-NetNat -Name 'Cordon-ab12' -InternalIPInterfaceAddressPrefix '10.77.0.0/24'") {
		t.Fatal("an open uplink must create the NAT")
	}
	if !strings.Contains(open, "'Cordon Lab''s net: DNS to host'") {
		t.Fatal("single quotes must be escaped")
	}
	if !strings.Contains(open, "-RemoteAddress @('10.77.0.0/24','192.168.5.0/24')") {
		t.Fatal("remote address list expected")
	}
	if samplePlan(false).Key() == samplePlan(true).Key() {
		t.Fatal("plan key must change with the uplink")
	}
	// Written out so the scripts can be syntax-checked by PowerShell itself.
	if dir := os.Getenv("CORDON_DUMP"); dir != "" {
		_ = os.WriteFile(dir+"/closed.ps1", []byte(closed), 0o600)
		_ = os.WriteFile(dir+"/open.ps1", []byte(open+uplinkOff("ab12", "x")), 0o600)
	}
}
