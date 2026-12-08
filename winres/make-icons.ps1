# Renders the app icon's PNGs from the SVG logo with headless Chrome or Edge.
# Run it only when the logo changes, then `go generate` to rebuild the .syso.
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

$browser = @(
  "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
  "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
  "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $browser) { throw 'Chrome or Edge is needed to render the icon.' }

function ConvertTo-FileUrl([string]$path) { 'file:///' + $path.Replace('\', '/') }

$large = ConvertTo-FileUrl (Resolve-Path ..\docs\media\logo.svg).Path
$small = ConvertTo-FileUrl (Resolve-Path .\logo-small.svg).Path
foreach ($size in 16, 20, 24, 32, 40, 48, 64, 128, 256) {
  $src = if ($size -le 24) { $small } else { $large }
  $out = Join-Path $PSScriptRoot "icon-$size.png"
  Remove-Item $out -ErrorAction SilentlyContinue

  # Chrome keeps a minimum window width, so the image is pinned to the top left corner of a page.
  $page = Join-Path $env:TEMP "cordon-icon-$size.html"
  "<body style=`"margin:0`"><img src=`"$src`" style=`"display:block;width:${size}px;height:${size}px`"></body>" |
    Set-Content -Encoding utf8 $page

  # Chrome logs harmless noise to stderr, which Windows PowerShell would treat as an error.
  $ErrorActionPreference = 'Continue'
  & $browser --headless --disable-gpu --hide-scrollbars --force-device-scale-factor=1 `
    --run-all-compositor-stages-before-draw --virtual-time-budget=2000 `
    --default-background-color=00000000 --window-size="$size,$size" `
    --screenshot="$out" (ConvertTo-FileUrl $page) 2>&1 | Out-Null
  $ErrorActionPreference = 'Stop'

  Remove-Item $page
  if (-not (Test-Path $out)) { throw "Rendering $out failed." }
}
Write-Host 'Rendered winres\icon-*.png' -ForegroundColor Green
