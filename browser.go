package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	cdpruntime "github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/cdproto/target"
	"github.com/chromedp/chromedp"
)

var samlHosts = [...]string{"cloud.tencent.com", "www.tencentcloud.com"}

const (
	samlReplyPath          = "/login/saml"
	samlLocalizedReplyPath = "/zh/account/login/saml"
	maxSAMLFormSize        = 3*maxAssertionSize + 4096
	browserTimeout         = 5 * time.Minute
)

type browserLoginFunc func(context.Context, string, string, bool, io.Writer) (string, error)

func browserPOSTDiagnostic(event *network.EventRequestWillBeSent) string {
	if event.Request == nil || event.Request.Method != http.MethodPost {
		return ""
	}
	u, err := url.Parse(event.Request.URL)
	if err != nil || u.Scheme != "https" || u.User != nil {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host != "tencentcloud.com" && host != "tencent.com" && !strings.HasSuffix(host, ".tencentcloud.com") && !strings.HasSuffix(host, ".tencent.com") {
		return ""
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if len(path) > 256 {
		path = "/[long path omitted]"
	}
	match := "not a supported SAML capture endpoint"
	if isSAMLPost(event.Request) {
		match = "matches a supported SAML capture endpoint"
	}
	return fmt.Sprintf("Tencent Cloud %s POST: %q (%s)", event.Type, host+path, match)
}

func validBrowser(name string) bool {
	switch name {
	case "auto", "edge", "chrome", "chromium", "windows-edge":
		return true
	default:
		return false
	}
}

func validateIDPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return errors.New("--idp-url must be an HTTPS URL without embedded credentials")
	}
	return nil
}

func isSAMLPost(request *network.Request) bool {
	if request == nil || request.Method != http.MethodPost {
		return false
	}
	u, err := url.Parse(request.URL)
	if err != nil || u.Scheme != "https" || u.User != nil ||
		(u.Port() != "" && u.Port() != "443") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	for _, allowedHost := range samlHosts {
		if host != allowedHost {
			continue
		}
		if u.EscapedPath() == samlReplyPath ||
			(host == "www.tencentcloud.com" && u.EscapedPath() == samlLocalizedReplyPath) {
			return true
		}
	}
	return false
}

func assertionFromForm(body string) (string, error) {
	if len(body) > maxSAMLFormSize {
		return "", errors.New("browser SAML form exceeds the input limit")
	}
	form, err := url.ParseQuery(body)
	if err != nil || len(form["SAMLResponse"]) != 1 {
		return "", errors.New("Tencent Cloud sign-in did not submit exactly one SAMLResponse field")
	}
	return readAssertion("-", strings.NewReader(form.Get("SAMLResponse")))
}

func browserPostData(ctx context.Context, event *fetch.EventRequestPaused) (string, error) {
	var body strings.Builder
	for _, entry := range event.Request.PostDataEntries {
		if entry == nil || entry.Bytes == "" {
			body.Reset()
			break
		}
		if base64.StdEncoding.DecodedLen(len(entry.Bytes)) > maxSAMLFormSize-body.Len() {
			return "", errors.New("browser SAML form exceeds the input limit")
		}
		data, err := base64.StdEncoding.DecodeString(entry.Bytes)
		if err != nil {
			return "", errors.New("could not decode the browser SAML form")
		}
		body.Write(data)
	}
	if body.Len() != 0 {
		return body.String(), nil
	}
	if event.NetworkID != "" {
		if data, err := network.GetRequestPostData(event.NetworkID).Do(ctx); err == nil {
			return data, nil
		}
	}
	return "", errors.New("could not read the browser SAML form")
}

func findBrowser(selection string) (string, error) {
	type candidate struct{ kind, path string }
	var candidates []candidate
	switch runtime.GOOS {
	case "windows":
		candidates = []candidate{{"edge", "msedge.exe"}, {"chrome", "chrome.exe"}, {"chromium", "chromium.exe"}}
		for _, variable := range []string{"ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"} {
			if root := os.Getenv(variable); root != "" {
				candidates = append(candidates,
					candidate{"edge", filepath.Join(root, "Microsoft", "Edge", "Application", "msedge.exe")},
					candidate{"chrome", filepath.Join(root, "Google", "Chrome", "Application", "chrome.exe")},
					candidate{"chromium", filepath.Join(root, "Chromium", "Application", "chrome.exe")},
				)
			}
		}
	case "linux":
		candidates = []candidate{{"edge", "microsoft-edge"}, {"edge", "microsoft-edge-stable"}, {"chrome", "google-chrome"}, {"chrome", "google-chrome-stable"}, {"chromium", "chromium"}, {"chromium", "chromium-browser"}}
	case "darwin":
		candidates = []candidate{
			{"edge", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"},
			{"chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"},
			{"chromium", "/Applications/Chromium.app/Contents/MacOS/Chromium"},
		}
	}
	for _, candidate := range candidates {
		if selection != "auto" && selection != candidate.kind {
			continue
		}
		if path, err := exec.LookPath(candidate.path); err == nil {
			return path, nil
		}
	}
	if selection != "auto" {
		return "", fmt.Errorf("browser %q not found; install it, select another browser, or use --saml-file", selection)
	}
	return "", errors.New("no supported browser found; install Edge, Chrome, or Chromium, or use --saml-file")
}

func fetchBrowserSAML(parent context.Context, idpURL, selection string, diagnostics bool, status io.Writer) (string, error) {
	if selection == "windows-edge" {
		return captureWSLEdge(parent, idpURL, diagnostics, status)
	}
	path, err := findBrowser(selection)
	if err != nil {
		return "", err
	}
	name := filepath.Base(path)
	var assertion string
	if runtime.GOOS == "windows" && strings.EqualFold(name, "msedge.exe") {
		assertion, err = captureNativeEdge(parent, path, idpURL, diagnostics, status)
	} else {
		assertion, err = captureBrowserSAML(parent, idpURL, diagnostics, status, chromedp.ExecPath(path))
	}
	if err != nil {
		return "", fmt.Errorf("%s: %w", name, err)
	}
	return assertion, nil
}

func browserStartupReason(err error) string {
	var pathErr *os.PathError
	var netErr *net.OpError
	detail := err.Error()
	// The browser driver's startup errors can contain raw browser output. Only return fixed messages.
	switch {
	case errors.Is(err, context.Canceled):
		return "browser startup was canceled"
	case errors.Is(err, context.DeadlineExceeded), detail == "websocket url timeout reached":
		return "timed out waiting for the browser's local debugging endpoint; check browser policy and whether the browser opens normally"
	case errors.Is(err, os.ErrPermission):
		return "the operating system denied access to the browser or temporary profile"
	case errors.Is(err, exec.ErrNotFound), errors.Is(err, os.ErrNotExist) && errors.As(err, &pathErr) && pathErr.Op == "fork/exec":
		return "the browser executable could not be found or has moved"
	case errors.As(err, &pathErr) && pathErr.Op == "mkdir":
		return "could not create a temporary browser profile; check access to the temporary directory"
	case errors.As(err, &netErr):
		return "could not connect to the browser's local debugging endpoint"
	case strings.HasPrefix(detail, "chrome failed to start:\n"):
		return "the browser exited before its local debugging endpoint became available; check whether it opens normally and allows automation"
	default:
		return "could not launch or initialize the browser's local debugging session"
	}
}

func handleBrowserRequest(executor context.Context, event *fetch.EventRequestPaused) (string, error) {
	if !isSAMLPost(event.Request) {
		if err := fetch.ContinueRequest(event.RequestID).Do(executor); err != nil {
			return "", errors.New("could not continue the browser sign-in")
		}
		return "", nil
	}
	body, err := browserPostData(executor, event)
	// Use the SAML response for STS rather than also signing in to the console.
	if stopErr := fetch.FailRequest(event.RequestID, network.ErrorReasonAborted).Do(executor); stopErr != nil {
		return "", errors.New("could not stop the browser SAML form submission")
	}
	if err != nil {
		return "", err
	}
	return assertionFromForm(body)
}

func captureBrowserSAML(parent context.Context, idpURL string, diagnostics bool, status io.Writer, options ...chromedp.ExecAllocatorOption) (string, error) {
	launch, cancel := context.WithTimeout(parent, browserTimeout)
	defer cancel()
	var address browserAddress
	options = append(options, chromedp.NoFirstRun, chromedp.NoDefaultBrowserCheck, chromedp.Flag("no-sandbox", false),
		chromedp.Flag("disable-sync", true), chromedp.Flag("remote-debugging-address", "127.0.0.1"), chromedp.CombinedOutput(&address))
	allocator, stop := chromedp.NewExecAllocator(launch, options...)
	defer stop()
	return captureBrowserTabs(allocator, launch, cancel, &address, idpURL, diagnostics, status)
}

func captureBrowserTabs(allocator, launch context.Context, cancel context.CancelFunc, address *browserAddress, idpURL string, diagnostics bool, status io.Writer, options ...chromedp.ContextOption) (string, error) {
	options = append(options, chromedp.WithErrorf(func(string, ...any) {}))
	tab, closeTab := chromedp.NewContext(allocator, options...)
	defer closeTab()

	requests := make(chan *fetch.EventRequestPaused, 16)
	var diagnosticMessages chan string
	if diagnostics {
		diagnosticMessages = make(chan string, 16)
	}
	report := func(message string) {
		if message != "" {
			select {
			case diagnosticMessages <- message:
			default:
			}
		}
	}
	chromedp.ListenTarget(tab, func(event any) {
		switch event := event.(type) {
		case *fetch.EventRequestPaused:
			if diagnostics {
				report(browserPOSTDiagnostic(&network.EventRequestWillBeSent{Type: event.ResourceType, Request: event.Request}))
			}
			select {
			case requests <- event:
			case <-tab.Done():
			default:
				cancel()
			}
		}
	})
	var patterns []*fetch.RequestPattern
	for _, host := range samlHosts {
		paths := []string{samlReplyPath}
		if host == "www.tencentcloud.com" {
			paths = append(paths, samlLocalizedReplyPath)
		}
		for _, replyPath := range paths {
			endpoint := "https://" + host + replyPath
			patterns = append(patterns,
				&fetch.RequestPattern{URLPattern: endpoint, RequestStage: fetch.RequestStageRequest},
				&fetch.RequestPattern{URLPattern: endpoint + `\?*`, RequestStage: fetch.RequestStageRequest})
		}
	}
	if diagnostics {
		for _, host := range []string{"tencentcloud.com", "tencent.com"} {
			patterns = append(patterns,
				&fetch.RequestPattern{URLPattern: "https://" + host + "/*", RequestStage: fetch.RequestStageRequest},
				&fetch.RequestPattern{URLPattern: "https://*." + host + "/*", RequestStage: fetch.RequestStageRequest})
		}
	}
	if err := chromedp.Run(tab); err != nil {
		return "", fmt.Errorf("could not start browser sign-in: %s; use --saml-file if unavailable", browserStartupReason(err))
	}
	enableCapture := func(watched context.Context) error {
		return chromedp.Run(watched, network.Enable().WithMaxPostDataSize(maxSAMLFormSize), fetch.Enable().WithPatterns(patterns))
	}
	if err := enableCapture(tab); err != nil {
		return "", errors.New("browser started, but could not enable SAML form handling through DevTools; check browser policy or use --saml-file")
	}
	state := chromedp.FromContext(tab)
	sessions, err := address.dial(launch)
	if err != nil {
		return "", err
	}
	defer sessions.conn.Close()
	// Install Fetch before resuming new pages so even an immediate SAML POST is observed.
	if err := target.SetAutoAttach(true, true).WithFlatten(true).WithFilter(target.Filter{{Type: "page"}, {Exclude: true}}).Do(cdp.WithExecutor(launch, sessions.executor(""))); err != nil {
		return "", errors.New("could not enable SAML capture in new browser tabs; check browser policy or use --saml-file")
	}
	if diagnostics {
		fmt.Fprintln(status, "Browser diagnostic: watching sign-in tabs for Tencent Cloud POSTs")
	}
	fmt.Fprintln(status, "Choose your account and complete sign-in and any MFA in the browser window.")
	navigation := make(chan error, 1)
	executor := cdp.WithExecutor(tab, state.Target)
	go func() {
		// Start navigation without waiting for a page load: redirects or the intercepted SAML POST can replace it.
		_, _, errorText, err := page.Navigate(idpURL).Do(executor)
		if err != nil || (errorText != "" && errorText != "net::ERR_ABORTED") {
			navigation <- errors.New("could not open the IdP application URL in the browser")
		}
	}()
	for {
		select {
		case message := <-diagnosticMessages:
			fmt.Fprintln(status, "Browser diagnostic:", message)
		case err := <-navigation:
			return "", err
		case sessionEvent := <-sessions.events:
			switch event := sessionEvent.value.(type) {
			case *target.EventAttachedToTarget:
				if !event.WaitingForDebugger || event.TargetInfo == nil || event.TargetInfo.Type != "page" {
					continue
				}
				popup := cdp.WithExecutor(launch, sessions.executor(event.SessionID))
				if err := fetch.Enable().WithPatterns(patterns).Do(popup); err != nil {
					return "", errors.New("could not enable SAML capture in the new sign-in tab")
				}
				if err := cdpruntime.RunIfWaitingForDebugger().Do(popup); err != nil {
					return "", errors.New("could not resume the new sign-in tab")
				}
				if diagnostics {
					fmt.Fprintln(status, "Browser diagnostic: now watching a new sign-in tab")
				}
			case *fetch.EventRequestPaused:
				if diagnostics {
					if message := browserPOSTDiagnostic(&network.EventRequestWillBeSent{Type: event.ResourceType, Request: event.Request}); message != "" {
						fmt.Fprintln(status, "Browser diagnostic: new-tab", message)
					}
				}
				assertion, err := handleBrowserRequest(cdp.WithExecutor(launch, sessions.executor(sessionEvent.session)), event)
				if assertion != "" || err != nil {
					return assertion, err
				}
			}
		case event := <-requests:
			assertion, err := handleBrowserRequest(executor, event)
			if assertion != "" || err != nil {
				return assertion, err
			}
		case <-sessions.done:
			return "", errors.New("browser sign-in ended before a Tencent Cloud SAML submission")
		case <-tab.Done():
			if errors.Is(launch.Err(), context.DeadlineExceeded) {
				return "", errors.New("browser sign-in timed out waiting for a Tencent Cloud SAML submission")
			}
			return "", errors.New("browser sign-in ended before a Tencent Cloud SAML submission")
		}
	}
}
