# Contributing

Thanks for taking a look. Issues and pull requests are both welcome.

## Build and test

Cordon is Windows-only and needs Go (the version in `go.mod`).

```powershell
go vet ./...
go test ./...
go build -trimpath -ldflags "-s -w -H windowsgui" -o cordon.exe .
```

`cordon.exe -dry-run` starts the UI with simulated adapters and traffic, without
touching the network stack or needing administrator rights. Use it for UI work.

## Pull requests

- Keep each pull request to one change, and say how you tested it.
- Run `gofmt`, `go vet` and `go test` before pushing; CI runs the same.
- Anything that touches isolation (firewall, DNS, uplink, sysnet) needs a test or
  a written note of how you checked that nothing leaks.
- No new dependencies without a reason in the description.

## Security issues

Report them privately; see [SECURITY.md](SECURITY.md).
