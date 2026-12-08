# Windows resources

The icon and version information of `cordon.exe`, in `rsrc_windows_amd64.syso` at the repository
root. The Go linker adds any `.syso` file beside `main.go` to the executable, so `go build` needs no
extra step.

| File | What it is |
| --- | --- |
| `icon-*.png` | The app icon at 16 to 256 px, rendered from the logo |
| `logo-small.svg` | The logo redrawn for 16-24 px: a heavier shield, no triangle lines |
| `make-icons.ps1` | Renders the PNGs from `docs/media/logo.svg` and `logo-small.svg` with headless Chrome or Edge |
| `gen/main.go` | Writes the `.syso` and `cordon.ico` from the PNGs and `core.Version` (standard library only) |
| `cordon.ico` | The same icon as a plain `.ico` file |

The window uses the icon through resource id 1 (`IconId: 1` in `main.go`).

## After changing the logo or the version

```powershell
.\winres\make-icons.ps1   # only when the logo changed
go generate ./...         # rewrites rsrc_windows_amd64.syso and winres\cordon.ico
```

Commit the results. The output is reproducible, and CI regenerates it and fails if the committed
`.syso` does not match its sources, so the binary file in the repository can always be checked
against them.
