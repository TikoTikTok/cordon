<p align="center">
  <img src="docs/media/hero.svg" width="100%" alt="Cordon. Isolated-by-default virtual networks for Windows. Nothing gets out unless you allow it. Three lab devices sit inside a closed segment behind this PC; two packets are dropped at the uplink, one matches an allow rule and reaches the internet.">
</p>

<p align="center">
  <a href="https://github.com/TikoTikTok/cordon/actions/workflows/check.yml"><img src="https://github.com/TikoTikTok/cordon/actions/workflows/check.yml/badge.svg" alt="check"></a>
  <a href="https://github.com/TikoTikTok/cordon/releases/latest"><img src="https://img.shields.io/github/v/release/TikoTikTok/cordon" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%2F11-0078D6" alt="Platform: Windows 10/11">
  <img src="https://img.shields.io/github/go-mod/go-version/TikoTikTok/cordon" alt="Go version">
</p>

<p align="center">
  <a href="#see-it-run">See it run</a> ·
  <a href="#what-it-does">What it does</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#download">Download</a> ·
  <a href="#run">Run</a> ·
  <a href="#traffic-monitoring">Traffic</a> ·
  <a href="#packet-inspector">Packet inspector</a> ·
  <a href="#limits-you-should-know">Limits</a> ·
  <a href="SECURITY.md">Security</a>
</p>

An isolated-by-default virtual network controller for Windows.

Pick an adapter (a VMware VMnet, a Hyper-V vEthernet, a USB Ethernet port with a
device on it), give this PC an address on it, and Cordon runs the network behind
it: DHCP, DNS, device access control and a stateful packet firewall. **Nothing on
that network can reach the internet or your other networks unless you open the
uplink and allow it with a rule.**

One executable, no installer. It runs as a normal desktop app in its own window
(no browser, no console), using the WebView2 runtime that ships with Windows 11.

## See it run

<p align="center">
  <a href="docs/media/cordon-demo.mp4"><img src="docs/media/cordon-demo.gif" width="800" alt="A 40-second film of Cordon in dry-run: a lab network of four machines starts with nothing allowed out. The uplink is opened after a confirmation, the Web out rule is switched on and applied, the Traffic page shows passed and dropped packets, a JSON packet is found and opened, its layers are shown linked to their bytes, and its connection view rebuilds the HTTP exchange with the JSON body as a tree. It ends on the Cordon logo and the line: Nothing gets out unless you allow it."></a>
</p>

One real session of Cordon in `-dry-run`, recorded in Chromium. Four lab machines join over DHCP and
nothing gets out. The person opens the uplink, turns on one rule, watches what it allows and what it
drops, filters the packets for `json` and opens one: the HTTP exchange rebuilt, its body as a tree.
Every click is a real click. How it was made, and how to make it again:
[docs/media/film](docs/media/film/README.md).

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/overview.png" alt="Overview of the Lab network: four clients, this PC, and the outside unreachable; DHCP and DNS on, the firewall judging traffic."></td>
    <td width="50%"><img src="docs/screenshots/firewall.png" alt="Firewall page: default policies and ordered rules with live hit counters; Web out (HTTP/HTTPS) turned on."></td>
  </tr>
  <tr>
    <td align="center">Overview: closed until you open it</td>
    <td align="center">Firewall: ordered, stateful rules with live hits</td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/traffic.png" alt="Traffic page: live download and upload, connections, dropped packets and a five-minute throughput chart."></td>
    <td width="50%"><img src="docs/screenshots/inspector-packet.png" alt="Packet inspector: one HTTP packet decoded layer by layer (IPv4, TCP, HTTP) with its bytes."></td>
  </tr>
  <tr>
    <td align="center">Traffic: live, per client and per connection</td>
    <td align="center">Packet inspector: every layer, linked to its bytes</td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/inspector-connection.png" alt="Connection view: the TCP stream rebuilt into HTTP messages, a gzip JSON response shown as a tree."></td>
    <td width="50%"><img src="docs/screenshots/uplink-confirm.png" alt="The confirmation Cordon shows before it opens the uplink."></td>
  </tr>
  <tr>
    <td align="center">Connection: HTTP rebuilt, JSON and XML as trees</td>
    <td align="center">Opening the uplink is always a decision</td>
  </tr>
</table>

The screenshots come from the same session (`node docs/media/film/record.mjs --probe`). In `-dry-run`
the traffic is simulated and the packet engine is replaced by the same rule engine judging that
simulated traffic, so everything on these pages works without administrator rights or a driver.

## What it does

| Area | Details |
| --- | --- |
| **Adapter & addressing** | Choose any adapter, set host address and subnet size, optionally leave the adapter's own address alone. Release the adapter back to automatic addressing with one click. Create a Hyper-V internal switch when Hyper-V is present. |
| **DHCP server** | Pool, lease time, DNS suffix, gateway and DNS options, reservations, persistent leases. Bound to the adapter address, so it never answers on other networks. By default no gateway is advertised while the uplink is closed. |
| **DNS resolver** | Resolves lease hostnames and custom records. Outside names are refused while isolated (so DNS is not a way out), forwarded only when you allow it. Domain blocklist. Optional sinkhole that answers every unknown name with an address you choose. |
| **Access control** | Known-devices-only admission, per-device reserved address, per-device block (no lease, all traffic dropped), and "require a lease" to drop clients that set their own static address. |
| **Firewall** | Ordered first-match rules over three chains (`input` clients → this PC, `forward` clients → outside, `output` this PC → clients), per-chain default policy, connection tracking, per-rule hit counters, live log of dropped packets. |
| **Uplink ("Network out")** | Off by default. When on, Windows NAT (WinNAT) carries traffic out, and only what the `forward` chain allows gets through. A default rule keeps clients out of private LAN ranges even then. |
| **Traffic** | Live throughput chart (download / upload, last 5 minutes), top clients, protocol and service mix, top destinations with names learned from DNS, the connection table, a packet feed with allowed / dropped verdicts, and one-click recording to a `.pcap` file that opens in Wireshark. |
| **Multiple networks** | Each with its own adapter, services and rules. |
| **Config** | JSON export / import. Everything lives in `%ProgramData%\Cordon`. |

## How it works

<p align="center">
  <img src="docs/media/how-it-works.svg" width="100%" alt="Lab devices sit on one adapter of this PC. Cordon gives that adapter an address and runs DHCP, DNS, access control and a stateful rule engine for it. The uplink to the internet is closed by default and opens only through allow rules. Every packet is recorded for the Traffic page and the packet inspector.">
</p>

## Download

Get **`cordon.exe`** from the [latest release](https://github.com/TikoTikTok/cordon/releases/latest).
It is the whole app: one file, no installer. GitHub Actions builds it from the tagged commit, with
a pinned Go toolchain, after the tests and a `govulncheck` scan pass. To check your download, compare
it with the release's `SHA256SUMS.txt` or verify its signed build provenance:

```powershell
Get-FileHash .\cordon.exe -Algorithm SHA256
gh attestation verify .\cordon.exe --repo TikoTikTok/cordon
```

The executable is not code-signed, so SmartScreen may warn the first time (**More info → Run
anyway**). Start with `.\cordon.exe -dry-run` to explore it without any system changes.

## Run

To build it yourself:

```powershell
.\build.ps1          # go generate, go vet, go test, build cordon.exe
.\cordon.exe         # asks for administrator rights, opens the Cordon window
```

Closing the window (or **Settings → Quit**) stops every network and closes every
uplink.

Flags: `-dry-run` (makes no system changes; DHCP and DNS listen on
`127.0.0.1:6767` and `127.0.0.1:5454`, the traffic is simulated and the firewall
rules judge that simulated traffic, so the whole interface can be explored
safely without the packet engine), `-data <dir>`, `-port 7878`, `-no-elevate`, `-browser` (show the
interface in your browser instead of the app window) and `-headless` (no
interface, serve only).

### Packet engine

Per-packet rules are enforced with [WinDivert](https://github.com/basil00/WinDivert),
an open-source signed capture driver. It is not bundled. Install it once:

```powershell
.\scripts\get-windivert.ps1
```

The script downloads the official release, verifies the driver's Authenticode
signature, prints the file hashes and puts `WinDivert.dll` and `WinDivert64.sys`
beside `cordon.exe`. Restart Cordon afterwards.

Without the engine Cordon still isolates (no NAT, forwarding disabled, no
gateway advertised) and still runs DHCP/DNS/access control, but:

- firewall rules are not enforced per packet; allow-rules of the `input` chain
  are mirrored into Windows Firewall so services stay reachable;
- the uplink is **held closed**, unless you explicitly tick "open the uplink
  without packet filtering".

## How isolation is enforced

1. **No route out.** With the uplink off Cordon removes its NAT, disables IPv4
   forwarding on the adapter and (by default) advertises no gateway.
2. **Packet engine.** Every IPv4 packet to, from or through this PC that involves
   the network's subnet is intercepted and reinjected only if the rules allow it.
   DHCP itself is exempt so address assignment never depends on the rule set.
3. **Fail closed.** The uplink is opened only after the packet engine is
   confirmed running. Stopping a network, quitting, or a failed apply removes the
   NAT. On start Cordon re-asserts the closed state for every stopped network.

Order of evaluation for a packet: blocked device → established connection →
lease requirement → rules top to bottom → chain default.

## Limits you should know

- **IPv4 only.** IPv6 is never forwarded by Cordon, but it is not filtered either.
- **Same-segment traffic** (client ↔ client) never passes through this PC, so no
  host firewall can filter it. Use separate networks to separate clients.
- **VMware VMnet8** has VMware's own NAT service, which gives guests internet
  access regardless of Cordon. Use a host-only VMnet. Turn off VMware's DHCP for
  the VMnet you hand to Cordon. The interface warns about both.
- **WinNAT** picks the outgoing interface from the Windows routing table and may
  refuse a second NAT network on some builds; the error is shown as-is.
- If the process is killed (not closed), an open uplink stays open until the
  next start. Close the window or use Quit.
- Non-first IP fragments carry no ports and fall through to the chain default.

## Traffic monitoring

The Traffic page reads packets from one of three sources, shown as a pill at
the top of the page:

- **Packet engine** – when WinDivert is enforcing, every intercepted packet is
  counted together with its verdict, so dropped traffic is visible too.
- **Driverless capture** – without WinDivert, a raw socket on the adapter
  address (promiscuous receive, needs administrator) observes traffic. It
  cannot see verdicts, and Windows does not deliver every packet type to raw
  sockets, so treat its numbers as a close estimate.
- **Simulated** – in `-dry-run`, made-up traffic so the page can be explored.

The **Watching** selector at the top of the page switches between the Cordon
network and any adapter of this PC (for example Wi-Fi). Watching an adapter is
read-only: nothing on it is changed or filtered, and destination names are
learned from the DNS answers seen on the wire. When the network is stopped or
its adapter has no link, the page starts on the PC's main connected adapter.

Windows Firewall hides most incoming packets from a driverless capture, so the
first time one starts Cordon adds an inbound allow rule for its own program
("Cordon traffic capture", group `Cordon:capture`) and removes it on exit. If
Cordon is killed instead of closed the rule stays until the next run; remove it
by hand with `Get-NetFirewallRule -Group 'Cordon:capture' | Remove-NetFirewallRule`.

Recordings are written to `%ProgramData%\Cordon\captures` as raw-IP pcap
files and stop on their own at 512 MB. Everything is kept in memory for the
last five minutes only; nothing but a recording you start is written to disk.

## Packet inspector

Click any packet on the Traffic page to open the inspector.

- **Packet**: every layer with named fields: IPv4, TCP (with options), UDP,
  ICMP (including the quoted packet in errors), IGMP, DNS / mDNS / LLMNR,
  DHCP, NTP, HTTP, SSDP, TLS records and handshakes (SNI, ALPN, cipher suites,
  supported versions, key share groups, certificates in TLS 1.2), QUIC long
  headers and SSH banners. Hovering a field highlights its bytes in the hex
  view and hovering a byte highlights the field it belongs to. The hex view can
  be switched off. Arrow keys move through the packet list.
- **Connection**: the packet's TCP connection (or UDP conversation) rebuilt in
  order, with retransmissions dropped and missing data marked. HTTP/1.x and
  HTTP/2 messages are listed with their headers and bodies; chunked transfer
  and gzip, deflate and Brotli encodings are decoded. JSON and XML bodies open
  as collapsible trees (or pretty-printed / raw / hex), form posts as a table,
  images as a preview. The whole stream is available as text or hex.
- **Filter**: the box above the packet list searches the stored history
  (protocol, address, port or any word of the summary, e.g. `http json`,
  `dns example.com`, `tls cdn`, `dropped`).

The most recent 64 MB (at most 200,000 packets) are kept in memory per
network or watched adapter.

### HTTPS

HTTPS payloads are encrypted, so by default the inspector shows the TLS
handshake only: version, cipher suite, server name and application protocol.
**HTTPS decryption** (button on the Traffic page, off by default) sets
`SSLKEYLOGFILE` for your Windows user so browsers that honour it (Chrome, Edge,
Firefox) write their TLS session keys to `%LOCALAPPDATA%\Cordon\tls-keys.log`;
Cordon then decrypts those connections (TLS 1.3 and TLS 1.2 AEAD suites) and
decodes the HTTP inside, HTTP/2 included. Browsers must be restarted, and only
connections opened afterwards can be decrypted. It does not cover other
devices, apps that ignore the variable, or HTTP/3 (QUIC). Anyone holding both
the key file and a capture can read those sessions; turning the option off
removes the variable and deletes the file.

## Verification status

Verified here by automated tests and a dry-run session: DHCP protocol handling
(offer/request/ack/nak, reservations, admission, pool exhaustion, real UDP
socket), DNS (local, blocklist, sinkhole, forwarding), firewall rule and
connection-tracking logic, configuration validation, the generated PowerShell
(syntax and every cmdlet/parameter name checked against the installed modules),
adapter discovery, the HTTP API and the interface.

The traffic recorder, pcap writer and the Traffic page were verified with unit
tests and simulated traffic in dry-run.

The dissectors, connection rebuilding, HTTP/1.x and HTTP/2 parsing and TLS
decryption are covered by tests that include real `crypto/tls` sessions
(HTTP/2 over TLS 1.3 and HTTP/1.1 over TLS 1.2) cut into TCP packets, and by
corrupted and truncated input.

**Not yet exercised on a live elevated system:** applying the adapter/NAT/Windows
Firewall script, DHCP over a real broadcast segment, the WinDivert binding
(packet interception) and both live traffic sources (engine tap, raw-socket
capture). Test with a throwaway VM before relying on it, in
particular that forwarded traffic is filtered while the uplink is open.

## Layout

```
main.go                 flags, elevation, lifecycle
internal/model          configuration + validation
internal/sysnet         adapter / NAT / Windows Firewall via PowerShell
internal/dhcp           DHCPv4 server
internal/dns            resolver
internal/fw             rule engine, connection tracking, WinDivert binding
internal/traffic        live traffic recorder, packet store, capture sources, pcap
internal/dissect        protocol decoders for the packet inspector
internal/stream         TCP reassembly, HTTP/1.x and HTTP/2 messages, body decoding
internal/tlsdec         TLS 1.2 / 1.3 decryption from an NSS key log
internal/core           reconciles configuration with the running system
internal/api            loopback HTTP API (session token + Host check)
ui/                     embedded web interface (no build step)
scripts/                WinDivert fetch script
winres/                 app icon + version info, built into rsrc_windows_amd64.syso
docs/media/             logo, hero animation, demo film and its HyperFrames source
```

## Use responsibly

Cordon changes adapter addresses and Windows Firewall rules and needs
administrator rights. Try it in a VM or on a spare adapter first. The packet
inspector and HTTPS decryption are for traffic on machines and networks you own
or are allowed to monitor; HTTPS decryption only works for programs you start
yourself with the key log turned on, and the **HTTPS decryption** button on the
Traffic page turns it off again.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Please report vulnerabilities privately,
as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
