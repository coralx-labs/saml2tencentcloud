package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/target"
	"github.com/chromedp/chromedp"
)

func windowsPowerShell(ctx context.Context, script string) *exec.Cmd {
	return exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop'; "+script)
}

func quotePowerShell(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func runningInWSL() bool {
	return runtime.GOOS == "linux" && os.Getenv("WSL_DISTRO_NAME") != ""
}

func defaultBrowser() string {
	if runningInWSL() {
		return "windows-edge"
	}
	return "edge"
}

func captureWSLEdge(parent context.Context, idpURL string, diagnostics bool, status io.Writer) (string, error) {
	if !runningInWSL() {
		return "", errors.New("--browser windows-edge requires Linux running in WSL with Windows interoperability enabled")
	}
	launch, cancel := context.WithTimeout(parent, browserTimeout)
	defer cancel()
	setup, stopSetup := context.WithTimeout(launch, 30*time.Second)
	defer stopSetup()
	temp, err := windowsPowerShell(setup, "[Console]::OutputEncoding=[Text.Encoding]::UTF8; [IO.Path]::GetTempPath()").Output()
	if err != nil {
		return "", errors.New("could not access Windows PowerShell from WSL")
	}
	linuxTemp, err := exec.CommandContext(setup, "wslpath", "-u", strings.TrimSpace(string(temp))).Output()
	if err != nil {
		return "", errors.New("could not locate Windows temporary files from WSL")
	}
	profile, err := os.MkdirTemp(strings.TrimSpace(string(linuxTemp)), "saml2tencentcloud-edge-")
	if err != nil {
		return "", errors.New("could not create an isolated Windows Edge profile")
	}
	defer os.RemoveAll(profile)
	windowsProfile, err := exec.CommandContext(setup, "wslpath", "-w", profile).Output()
	if err != nil {
		return "", errors.New("could not resolve the isolated profile's Windows path")
	}
	script := `$edge = foreach ($root in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA)) {
 if ($root) { $path = Join-Path $root 'Microsoft\Edge\Application\msedge.exe'; if (Test-Path -LiteralPath $path -PathType Leaf) { $path; break } }
}
if (!$edge) { exit 1 }
$profile = ` + quotePowerShell(strings.TrimSpace(string(windowsProfile))) + `
$args = '--user-data-dir="' + $profile + '" --remote-debugging-address=127.0.0.1 --remote-debugging-port=0 --no-first-run --no-default-browser-check --disable-sync about:blank'
$browser = Start-Process -FilePath $edge -ArgumentList $args -PassThru
try { [void][Console]::OpenStandardInput().ReadByte() } finally { if (!$browser.HasExited) { $browser.Kill(); $browser.WaitForExit() } }
`
	// Keep this process alive until cleanup so it can stop only the isolated Edge instance it launched.
	cmd := windowsPowerShell(context.Background(), script)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return "", errors.New("could not initialize Windows Edge launcher")
	}
	if err := cmd.Start(); err != nil {
		stdin.Close()
		return "", errors.New("could not launch Windows Edge; check WSL interoperability")
	}
	stopped := make(chan struct{})
	go func() { _ = cmd.Wait(); close(stopped) }()
	defer func() {
		stdin.Close()
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-stopped
		}
	}()
	port, path, err := waitForEdgeEndpoint(setup, stopped, filepath.Join(profile, "DevToolsActivePort"))
	if err != nil {
		return "", err
	}
	relayCtx, stopRelay := context.WithCancel(launch)
	defer stopRelay()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", errors.New("could not create a private WSL browser connection")
	}
	defer listener.Close()
	go relayEdgeConnections(relayCtx, listener, port, path)
	address := &browserAddress{url: "ws://" + listener.Addr().String() + path}
	startupTab, err := findEdgeStartupTab(setup, address)
	if err != nil {
		return "", err
	}
	allocator, stop := chromedp.NewRemoteAllocator(launch, address.url, chromedp.NoModifyURL)
	defer stop()
	return captureBrowserTabs(allocator, launch, cancel, address, idpURL, diagnostics, status, chromedp.WithTargetID(startupTab))
}

func findEdgeStartupTab(ctx context.Context, address *browserAddress) (target.ID, error) {
	sessions, err := address.dial(ctx)
	if err != nil {
		return "", err
	}
	defer sessions.conn.Close()
	executor := cdp.WithExecutor(ctx, sessions.executor(""))
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		tabs, err := target.GetTargets().Do(executor)
		if err != nil {
			return "", errors.New("could not find the isolated Windows Edge startup tab")
		}
		for _, tab := range tabs {
			if tab.Type == "page" && tab.URL == "about:blank" {
				return tab.TargetID, nil
			}
		}
		select {
		case <-ctx.Done():
			return "", errors.New("Windows Edge did not open its isolated startup tab")
		case <-tick.C:
		}
	}
}

func waitForEdgeEndpoint(ctx context.Context, stopped <-chan struct{}, file string) (int, string, error) {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		if data, err := os.ReadFile(file); err == nil {
			parts := strings.Fields(string(data))
			if len(parts) == 2 {
				port, err := strconv.Atoi(parts[0])
				if err == nil && port > 0 && port <= 65535 && strings.HasPrefix(parts[1], "/devtools/browser/") && !strings.ContainsAny(parts[1], "?#\\") {
					return port, parts[1], nil
				}
			}
		}
		select {
		case <-stopped:
			return 0, "", errors.New("Windows Edge launcher exited before its local browser connection was available")
		case <-ctx.Done():
			return 0, "", errors.New("Windows Edge did not start its local browser connection; check that Edge permits automation")
		case <-tick.C:
		}
	}
}

func relayEdgeConnections(ctx context.Context, listener net.Listener, port int, path string) {
	// Use Windows process pipes to reach Windows loopback even when WSL uses NAT.
	script := fmt.Sprintf(`$tcp = New-Object Net.Sockets.TcpClient
try {
 $tcp.Connect('127.0.0.1', %d)
 $stream = $tcp.GetStream()
 $in = [Console]::OpenStandardInput().CopyToAsync($stream)
 $out = $stream.CopyToAsync([Console]::OpenStandardOutput())
 [void][Threading.Tasks.Task]::WaitAny([Threading.Tasks.Task[]]@($in, $out))
} finally { $tcp.Dispose() }`, port)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			defer context.AfterFunc(ctx, func() { conn.Close() })()
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			limited := &io.LimitedReader{R: conn, N: 16 << 10}
			reader := bufio.NewReader(limited)
			request, err := http.ReadRequest(reader)
			if err != nil || request.Method != http.MethodGet || request.RequestURI != path || !strings.EqualFold(request.Header.Get("Upgrade"), "websocket") || request.Body != http.NoBody {
				return
			}
			_ = conn.SetReadDeadline(time.Time{})
			cmd := windowsPowerShell(ctx, script)
			input, err := cmd.StdinPipe()
			if err != nil {
				return
			}
			cmd.Stdout = conn
			if err := cmd.Start(); err != nil {
				input.Close()
				return
			}
			go func() {
				defer input.Close()
				if request.Write(input) == nil {
					_, _ = io.Copy(input, io.MultiReader(io.LimitReader(reader, int64(reader.Buffered())), conn))
				}
			}()
			_ = cmd.Wait()
		}()
	}
}
