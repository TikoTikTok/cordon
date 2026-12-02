// Cordon: an isolated-by-default virtual network controller for Windows.
package main

import (
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"cordon/internal/api"
	"cordon/internal/core"
	"cordon/internal/sysnet"
)

func openBrowser(url string) {
	_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
}

func main() {
	port := flag.Int("port", 7878, "local port for the web interface")
	data := flag.String("data", "", `data directory (default %ProgramData%\Cordon)`)
	dryRun := flag.Bool("dry-run", false, "make no system changes; DHCP/DNS listen on 127.0.0.1 test ports")
	noElevate := flag.Bool("no-elevate", false, "do not ask for administrator rights")
	noBrowser := flag.Bool("no-browser", false, "do not open the web interface automatically")
	flag.Parse()

	url := fmt.Sprintf("http://127.0.0.1:%d/", *port)
	elevated := sysnet.IsElevated()
	if !elevated && !*dryRun && !*noElevate {
		exe, _ := os.Executable()
		if err := sysnet.RelaunchElevated(exe, os.Args[1:]); err != nil {
			fmt.Println("Cordon needs administrator rights to manage adapters, NAT and the firewall.")
			fmt.Println(err)
			fmt.Println("Run it again and accept the prompt, or use -dry-run to explore the interface.")
			time.Sleep(6 * time.Second)
			os.Exit(1)
		}
		return
	}

	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		// Most likely Cordon is already running: just show it.
		fmt.Printf("Port %d is in use (is Cordon already running?). Opening %s\n", *port, url)
		if !*noBrowser {
			openBrowser(url)
		}
		time.Sleep(2 * time.Second)
		return
	}

	dir := *data
	if dir == "" {
		base := os.Getenv("ProgramData")
		if base == "" {
			base = "."
		}
		dir = filepath.Join(base, "Cordon")
		if *dryRun {
			dir = filepath.Join(os.TempDir(), "cordon-dry-run")
		}
	}
	m, err := core.New(dir, *dryRun, elevated)
	if err != nil {
		fmt.Println("cannot start:", err)
		time.Sleep(6 * time.Second)
		os.Exit(1)
	}

	fmt.Printf("Cordon %s  -  %s\n", core.Version, url)
	fmt.Println("Keep this window open. Closing it stops every network and closes every uplink.")
	srv := api.New(m, *port)
	go func() { _ = http.Serve(ln, srv.Handler()) }()
	if !*noBrowser {
		openBrowser(url)
	}
	go m.Startup()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	select {
	case <-sig:
	case <-srv.Quit:
	}
	fmt.Println("Shutting down: stopping networks and closing uplinks...")
	m.Shutdown()
}
