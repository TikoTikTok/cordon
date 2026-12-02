<#
  Fetches WinDivert (the packet capture driver Cordon's firewall uses) from its
  official GitHub release and places WinDivert.dll + WinDivert64.sys beside
  cordon.exe. The driver's Authenticode signature is verified before anything
  is kept. Run from the repository root:  .\scripts\get-windivert.ps1
#>
param(
  [string]$Version = '2.2.2',
  [string]$Destination = (Split-Path -Parent $PSScriptRoot)
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$url = "https://github.com/basil00/WinDivert/releases/download/v$Version/WinDivert-$Version-A.zip"
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("windivert-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
  $zip = Join-Path $tmp 'windivert.zip'
  Write-Host "Downloading $url"
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing
  Write-Host ("Archive SHA256: " + (Get-FileHash $zip -Algorithm SHA256).Hash)
  Expand-Archive -Path $zip -DestinationPath $tmp

  $x64 = Get-ChildItem -Path $tmp -Recurse -Directory | Where-Object { $_.Name -eq 'x64' } | Select-Object -First 1
  if (-not $x64) { throw 'The archive has no x64 folder; unexpected layout.' }
  $dll = Join-Path $x64.FullName 'WinDivert.dll'
  $sys = Join-Path $x64.FullName 'WinDivert64.sys'
  foreach ($f in $dll, $sys) { if (-not (Test-Path $f)) { throw "Missing $(Split-Path -Leaf $f) in the archive." } }

  # A kernel driver must carry a valid signature; refuse anything else.
  $sig = Get-AuthenticodeSignature $sys
  if ($sig.Status -ne 'Valid') { throw "WinDivert64.sys signature is '$($sig.Status)': refusing to install it." }
  Write-Host ("Driver signed by: " + $sig.SignerCertificate.Subject)

  Copy-Item $dll, $sys -Destination $Destination -Force
  Write-Host ("WinDivert.dll   SHA256: " + (Get-FileHash (Join-Path $Destination 'WinDivert.dll') -Algorithm SHA256).Hash)
  Write-Host ("WinDivert64.sys SHA256: " + (Get-FileHash (Join-Path $Destination 'WinDivert64.sys') -Algorithm SHA256).Hash)
  Write-Host "Installed into $Destination. Restart Cordon to enable the packet engine." -ForegroundColor Green
}
finally {
  Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
