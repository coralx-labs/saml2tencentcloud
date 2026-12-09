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
	"github.com/chromedp/chromedp"
)

var samlHosts = [...]string{"cloud.tencent.com", "www.tencentcloud.com"}

const (
	samlReplyPath   = "/login/saml"
	maxSAMLFormSize = 3*maxAssertionSize + 4096
	browserTimeout  = 5 * time.Minute
)

type browserLoginFunc func(context.Context, string, io.Writer) (string, error)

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
	if err != nil || u.Scheme != "https" || u.User != nil || u.EscapedPath() != samlReplyPath ||
		(u.Port() != "" && u.Port() != "443") {
		return false
	}
	for _, host := range samlHosts {
		if strings.EqualFold(u.Hostname(), host) {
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

func findBrowser() (string, error) {
	var names []string
	switch runtime.GOOS {
	case "windows":
		names = []string{"msedge.exe", "chrome.exe", "chromium.exe"}
	case "linux":
		names = []string{"microsoft-edge", "microsoft-edge-stable", "google-chrome", "google-chrome-stable", "chromium", "chromium-browser"}
	case "darwin":
		for _, path := range []string{"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Chromium.app/Contents/MacOS/Chromium"} {
			if resolved, err := exec.LookPath(path); err == nil {
				return resolved, nil
			}
		}
	}
	for _, name := range names {
		if path, err := exec.LookPath(name); err == nil {
			return path, nil
		}
	}
	if runtime.GOOS == "windows" {
		for _, variable := range []string{"ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"} {
			if root := os.Getenv(variable); root != "" {
				for _, path := range []string{
					filepath.Join(root, "Microsoft", "Edge", "Application", "msedge.exe"),
					filepath.Join(root, "Google", "Chrome", "Application", "chrome.exe"),
					filepath.Join(root, "Chromium", "Application", "chrome.exe"),
				} {
					if resolved, err := exec.LookPath(path); err == nil {
						return resolved, nil
					}
				}
			}
		}
	}
	return "", errors.New("no supported browser found; install Edge, Chrome, or Chromium, or use --saml-file")
}

func fetchBrowserSAML(parent context.Context, idpURL string, status io.Writer) (string, error) {
	path, err := findBrowser()
	if err != nil {
		return "", err
	}
	assertion, err := captureBrowserSAML(parent, idpURL, status, chromedp.ExecPath(path))
	if err != nil {
		return "", fmt.Errorf("%s: %w", filepath.Base(path), err)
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

func captureBrowserSAML(parent context.Context, idpURL string, status io.Writer, options ...chromedp.ExecAllocatorOption) (string, error) {
	launch, cancel := context.WithTimeout(parent, browserTimeout)
	defer cancel()
	options = append(options, chromedp.NoFirstRun, chromedp.NoDefaultBrowserCheck, chromedp.Flag("no-sandbox", false),
		chromedp.Flag("disable-sync", true), chromedp.Flag("remote-debugging-address", "127.0.0.1"))
	allocator, stop := chromedp.NewExecAllocator(launch, options...)
	defer stop()
	tab, closeTab := chromedp.NewContext(allocator, chromedp.WithErrorf(func(string, ...any) {}))
	defer closeTab()

	requests := make(chan *fetch.EventRequestPaused, 8)
	chromedp.ListenTarget(tab, func(event any) {
		if paused, ok := event.(*fetch.EventRequestPaused); ok {
			select {
			case requests <- paused:
			case <-tab.Done():
			default:
				cancel()
			}
		}
	})
	var patterns []*fetch.RequestPattern
	for _, host := range samlHosts {
		endpoint := "https://" + host + samlReplyPath
		patterns = append(patterns,
			&fetch.RequestPattern{URLPattern: endpoint, RequestStage: fetch.RequestStageRequest},
			&fetch.RequestPattern{URLPattern: endpoint + `\?*`, RequestStage: fetch.RequestStageRequest})
	}
	if err := chromedp.Run(tab); err != nil {
		return "", fmt.Errorf("could not start browser sign-in: %s; use --saml-file if unavailable", browserStartupReason(err))
	}
	if err := chromedp.Run(tab, network.Enable().WithMaxPostDataSize(maxSAMLFormSize), fetch.Enable().WithPatterns(patterns)); err != nil {
		return "", errors.New("browser started, but could not enable SAML form handling through DevTools; check browser policy or use --saml-file")
	}
	fmt.Fprintln(status, "Complete sign-in and MFA in the browser window.")
	navigation := make(chan error, 1)
	go func() { navigation <- chromedp.Run(tab, chromedp.Navigate(idpURL)) }()
	executor := cdp.WithExecutor(tab, chromedp.FromContext(tab).Target)
	for {
		select {
		case err := <-navigation:
			if err != nil {
				return "", errors.New("could not open the IdP application URL in the browser")
			}
		case event := <-requests:
			if event.ResourceType != network.ResourceTypeDocument || !isSAMLPost(event.Request) {
				if err := fetch.ContinueRequest(event.RequestID).Do(executor); err != nil {
					return "", errors.New("could not continue the browser sign-in")
				}
				continue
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
		case <-tab.Done():
			if errors.Is(launch.Err(), context.DeadlineExceeded) {
				return "", errors.New("browser sign-in timed out waiting for a Tencent Cloud SAML submission")
			}
			return "", errors.New("browser sign-in ended before a Tencent Cloud SAML submission")
		}
	}
}
