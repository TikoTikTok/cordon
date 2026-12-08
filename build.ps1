# Builds cordon.exe (single file, no dependencies beyond the Go toolchain).
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
function Invoke-Step([scriptblock]$step) {
  & $step
  if ($LASTEXITCODE -ne 0) { throw "Failed: $step" }
}
Invoke-Step { go generate ./... }   # the icon and version info (winres/gen)
Invoke-Step { go vet ./... }
Invoke-Step { go test ./... }
Invoke-Step { go build -trimpath -ldflags "-s -w -H windowsgui" -o cordon.exe . }
Write-Host "Built $(Join-Path $PSScriptRoot 'cordon.exe')" -ForegroundColor Green
