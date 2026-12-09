package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/chromedp/cdproto/browser"
	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/chromedp"
)

func captureNativeEdge(parent context.Context, path, idpURL string, diagnostics bool, status io.Writer) (string, error) {
	launch, cancel := context.WithTimeout(parent, browserTimeout)
	defer cancel()
	profile, err := os.MkdirTemp("", "saml2tencentcloud-edge-")
	if err != nil {
		return "", errors.New("could not create an isolated Edge profile; check access to the temporary directory")
	}
	defer os.RemoveAll(profile)

	cmd := exec.CommandContext(launch, path, "--user-data-dir="+profile, "--remote-debugging-address=127.0.0.1",
		"--remote-debugging-port=0", "--no-first-run", "--no-default-browser-check", "--disable-sync", "about:blank")
	if compat := strings.TrimSpace(os.Getenv("__COMPAT_LAYER")); compat == "" || strings.EqualFold(compat, "RunAsInvoker") {
		// Supply an explicit child environment even if the shell shows no compatibility layer.
		cmd.Env = append(cmd.Environ(), "__COMPAT_LAYER=")
	}
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("could not start browser sign-in: %s; use --saml-file if unavailable", browserStartupReason(err))
	}
	stopped, failed := make(chan struct{}), make(chan struct{})
	go func() {
		err := cmd.Wait()
		close(stopped)
		// A successful launcher exit can hand off startup to another Edge process.
		if err != nil {
			close(failed)
		}
	}()
	defer func() {
		cancel()
		<-stopped
	}()

	setup, stopSetup := context.WithTimeout(launch, 20*time.Second)
	defer stopSetup()
	port, wsPath, err := waitForEdgeEndpoint(setup, failed, filepath.Join(profile, "DevToolsActivePort"))
	if err != nil {
		if diagnostics {
			select {
			case <-stopped:
				if state := cmd.ProcessState; state != nil {
					fmt.Fprintf(status, "Browser diagnostic: Edge exited with code %d before DevTools was ready\n", state.ExitCode())
				}
			default:
			}
		}
		return "", fmt.Errorf("could not start browser sign-in: %w; use --saml-file if unavailable", err)
	}
	address := &browserAddress{url: fmt.Sprintf("ws://127.0.0.1:%d%s", port, wsPath)}
	defer closeIsolatedEdge(address)
	startupTab, err := findEdgeStartupTab(setup, address)
	if err != nil {
		return "", err
	}
	stopSetup()
	allocator, stop := chromedp.NewRemoteAllocator(launch, address.url, chromedp.NoModifyURL)
	defer stop()
	return captureBrowserTabs(allocator, launch, cancel, address, idpURL, diagnostics, status, chromedp.WithTargetID(startupTab))
}

func closeIsolatedEdge(address *browserAddress) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	session, err := address.dial(ctx)
	if err == nil {
		defer session.conn.Close()
		_ = browser.Close().Do(cdp.WithExecutor(ctx, session.executor("")))
	}
}
