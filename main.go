// Cordon: an isolated-by-default virtual network controller for Windows.
package main

//go:generate go run ./winres/gen

import (
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	webview2 "github.com/jchv/go-webview2"

	"cordon/internal/api"
	"cordon/internal/core"
	"cordon/internal/sysnet"
)

func init() {
	// The window's message loop must stay on the thread that created it.
	runtime.LockOSThread()
}

// alert shows a native message box; the app normally has no console.
func alert(msg string, isError bool) {
	fmt.Println(msg)
	title, _ := syscall.UTF16PtrFromString("Cordon")
	text, _ := syscall.UTF16PtrFromString(msg)
	flags := uintptr(0x40) // MB_ICONINFORMATION
	if isError {
		flags = 0x10 // MB_ICONERROR
	}
	syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(text)), uintptr(unsafe.Pointer(title)), flags)
}

func main() {
	port := flag.Int("port", 7878, "loopback port the interface is served on")
	data := flag.String("data", "", `data directory (default %ProgramData%\Cordon)`)
	dryRun := flag.Bool("dry-run", false, "make no system changes; DHCP/DNS listen on 127.0.0.1 test ports")
	noElevate := flag.Bool("no-elevate", false, "do not ask for administrator rights")
	browser := flag.Bool("browser", false, "show the interface in the default browser instead of the app window")
	headless := flag.Bool("headless", false, "show no interface at all (serve only)")
	flag.Parse()

	url := fmt.Sprintf("http://127.0.0.1:%d/", *port)
	elevated := sysnet.IsElevated()
	if !elevated && !*dryRun && !*noElevate {
		exe, _ := os.Executable()
		if err := sysnet.RelaunchElevated(exe, os.Args[1:]); err != nil {
			alert("Cordon needs administrator rights to manage adapters, NAT and the firewall.\n\n"+
				"Start it again and accept the prompt, or run it with -dry-run to explore the interface.", true)
			os.Exit(1)
		}
		return
	}

	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		alert(fmt.Sprintf("Cordon is already running (port %d is in use).", *port), false)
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
		alert("Cordon cannot start: "+err.Error(), true)
		os.Exit(1)
	}

	fmt.Printf("Cordon %s  -  %s\n", core.Version, url)
	srv := api.New(m, *port)
	go func() { _ = http.Serve(ln, srv.Handler()) }()
	go m.Startup()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	stop := make(chan struct{})
	go func() {
		select {
		case <-sig:
		case <-srv.Quit:
		}
		close(stop)
	}()

	var w webview2.WebView
	if !*browser && !*headless {
		title := "Cordon"
		if *dryRun {
			title = "Cordon (dry-run)"
		}
		w = webview2.NewWithOptions(webview2.WebViewOptions{
			AutoFocus:     true,
			DataPath:      filepath.Join(dir, "window"),
			WindowOptions: webview2.WindowOptions{Title: title, Width: 1380, Height: 900, Center: true, IconId: 1}, // winres: RT_GROUP_ICON 1
		})
		if w == nil {
			alert("The app window could not be created because the Microsoft Edge WebView2 runtime is missing.\n\n"+
				"Cordon will open in your browser instead.", false)
			*browser = true
		}
	}

	switch {
	case w != nil:
		// The app window: closing it, Settings > Quit, or Ctrl+C all end here.
		w.SetSize(1040, 680, webview2.HintMin)
		w.Navigate(url)
		go func() {
			<-stop
			w.Dispatch(w.Terminate)
		}()
		w.Run()
		w.Destroy()
	case *browser:
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
		fmt.Println("Keep this window open. Closing it stops every network and closes every uplink.")
		<-stop
	default:
		<-stop
	}
	fmt.Println("Shutting down: stopping networks and closing uplinks...")
	m.Shutdown()
}
