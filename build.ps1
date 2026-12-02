# Builds cordon.exe (single file, no dependencies beyond the Go toolchain).
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
go vet ./...
go test ./...
go build -trimpath -ldflags "-s -w" -o cordon.exe .
Write-Host "Built $(Join-Path $PSScriptRoot 'cordon.exe')" -ForegroundColor Green
