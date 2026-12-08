## Download

**`cordon.exe`** is the whole app: one file, no installer. It opens in its own window using the
WebView2 runtime that ships with Windows 11 (on Windows 10, install the Evergreen WebView2 runtime if
it is missing).

```powershell
.\cordon.exe            # asks for administrator rights, opens the Cordon window
.\cordon.exe -dry-run   # try it first: no system changes, simulated traffic
```

The packet engine needs WinDivert, which is not bundled: see
[Packet engine](https://github.com/TikoTikTok/cordon#packet-engine) in the README.

**Verify the download.** The file is built by GitHub Actions from the tagged commit. Compare its hash
with `SHA256SUMS.txt`, or check its build provenance with the GitHub CLI:

```powershell
Get-FileHash .\cordon.exe -Algorithm SHA256
gh attestation verify .\cordon.exe --repo TikoTikTok/cordon
```

The executable is not code-signed, so Windows SmartScreen may warn on first run
(**More info → Run anyway**).
