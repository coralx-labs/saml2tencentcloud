package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
)

const (
	readRole    = "qcs::cam::uin/123:roleName/ReadOnly"
	adminRole   = "qcs::cam::uin/123:roleName/Admin"
	camProvider = "qcs::cam::uin/123:saml-provider/CorporateIdP"
)

func roleAssertion(value string) string {
	return base64.StdEncoding.EncodeToString([]byte(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:Assertion><saml:AttributeStatement><saml:Attribute Name="` + camRoleClaim + `"><saml:AttributeValue>` + value + `</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>`))
}

func TestBrowserLoginSelectsDiscoveredCAMRole(t *testing.T) {
	store := profileStore{dir: t.TempDir()}
	const idp = "https://idp.example.invalid/tcloud-app"
	var out, stderr bytes.Buffer
	args := []string{"configure", "--profile", "work", "--idp-url", idp, "--region", "ap-guangzhou"}
	if code := run(context.Background(), args, strings.NewReader(""), &out, &stderr, nil, store); code != 0 {
		t.Fatalf("configure returned %d: %s", code, &stderr)
	}
	assertion := roleAssertion(readRole + ";" + adminRole + "," + camProvider)
	for _, tc := range []struct {
		name, selection string
		flags           []string
		wantRole        string
		wsl             bool
	}{
		{"menu", "1\n", nil, readRole, false},
		{"WSL default", "1\n", nil, readRole, true},
		{"explicit role", "", []string{"--role-arn", adminRole, "--browser", "chrome", "--browser-diagnostics"}, adminRole, true},
		{"reject an unlisted role", "", []string{"--role-arn", "qcs::cam::uin/123:roleName/Other"}, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			distro := ""
			if tc.wsl {
				distro = "Ubuntu"
			}
			t.Setenv("WSL_DISTRO_NAME", distro)
			var out, stderr bytes.Buffer
			args := append([]string{"login", "--json", "--profile", "work"}, tc.flags...)
			called := false
			code := runWithBrowser(context.Background(), args, strings.NewReader(tc.selection), &out, &stderr,
				func(_ context.Context, region string, req assumeRoleRequest) (credentials, error) {
					called = true
					if tc.wantRole == "" || req.RoleARN != tc.wantRole || req.PrincipalARN != camProvider || req.Assertion != assertion || region != "ap-guangzhou" {
						t.Fatal("unexpected STS exchange parameters")
					}
					return credentials{Token: "temporary-token"}, nil
				}, store, func(_ context.Context, gotURL, selection string, diagnostics bool, _ io.Writer) (string, error) {
					if diagnostics != (tc.wantRole == adminRole) {
						t.Errorf("unexpected browser diagnostics flag: %t", diagnostics)
					}
					wantBrowser := "edge"
					if tc.wsl && runtime.GOOS == "linux" {
						wantBrowser = "windows-edge"
					}
					if tc.wantRole == adminRole {
						wantBrowser = "chrome"
					}
					if selection != wantBrowser {
						t.Errorf("browser selection = %q, want %q", selection, wantBrowser)
					}
					if gotURL != idp {
						t.Fatal("browser did not receive the configured IdP URL")
					}
					return assertion, nil
				})
			if tc.wantRole == "" {
				if code != 1 || called || !strings.Contains(stderr.String(), "no CAM role") || out.Len() != 0 {
					t.Fatalf("unlisted role did not fail cleanly: exit %d, stderr %q", code, stderr.String())
				}
				return
			}
			if code != 0 || !called || strings.Contains(out.String(), "Select a role") || strings.Contains(stderr.String(), assertion) {
				t.Fatalf("exit %d, exchange called %t, stdout %q, stderr %q", code, called, out.String(), stderr.String())
			}
			if (tc.selection != "") != strings.Contains(stderr.String(), "Select a role") {
				t.Fatalf("unexpected role prompt behavior: %q", stderr.String())
			}
		})
	}
}

func TestExplicitStdinOverridesBrowser(t *testing.T) {
	store := profileStore{dir: t.TempDir()}
	if err := store.save("work", profileSettings{IDPURL: "https://idp.example.invalid/tcloud-app", Region: "ap-guangzhou"}); err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	args := []string{"login", "--json", "--profile", "work", "--saml-file", "-"}
	code := runWithBrowser(context.Background(), args, strings.NewReader(roleAssertion(readRole+","+camProvider)), &out, &stderr,
		func(_ context.Context, _ string, req assumeRoleRequest) (credentials, error) {
			if req.RoleARN != readRole || req.PrincipalARN != camProvider {
				t.Fatal("sole role was not selected from stdin")
			}
			return credentials{}, nil
		}, store, func(context.Context, string, string, bool, io.Writer) (string, error) {
			t.Fatal("explicit SAML input opened the browser")
			return "", nil
		})
	if code != 0 || out.Len() == 0 || stderr.Len() != 0 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), stderr.String())
	}
}

func TestBrowserCapturesSAMLInOriginalAndNewTabs(t *testing.T) {
	if os.Getenv("SAML2TENCENTCLOUD_BROWSER_TEST") != "1" {
		t.Skip("set SAML2TENCENTCLOUD_BROWSER_TEST=1 to run the local Chromium smoke test")
	}
	windowsEdge := os.Getenv("SAML2TENCENTCLOUD_WSL_EDGE_TEST") == "1"
	var browser string
	if !windowsEdge {
		var err error
		browser, err = findBrowser("auto")
		if err != nil {
			t.Fatal(err)
		}
	}
	assertion := roleAssertion(readRole + "," + camProvider)
	mux := http.NewServeMux()
	mux.HandleFunc("/popup", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<script>window.open('/submit','_blank','noopener')</script>`)
	})
	mux.HandleFunc("/submit", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<form id="handoff" method="post" action="https://www.tencentcloud.com/zh/account/login/saml?example=private"><input type="hidden" name="SAMLResponse" value="%s"></form><script>document.getElementById('handoff').submit()</script>`, assertion)
	})
	mux.HandleFunc("/xhr", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<script>fetch('https://www.tencentcloud.com/login/saml?example=private',{method:'POST',mode:'no-cors',body:new URLSearchParams({SAMLResponse:%q})})</script>`, assertion)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	for _, tc := range []struct{ name, path string }{{"original tab", "/submit"}, {"new tab", "/popup"}, {"XHR POST", "/xhr"}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()
			var status bytes.Buffer
			var got string
			var err error
			if windowsEdge {
				if tc.path == "/popup" {
					t.Skip("the Windows Edge smoke test uses default popup policy")
				}
				got, err = captureWSLEdge(ctx, server.URL+tc.path, true, &status)
			} else {
				got, err = captureBrowserSAML(ctx, server.URL+tc.path, true, &status, chromedp.ExecPath(browser),
					chromedp.Headless, chromedp.Flag("disable-popup-blocking", true), chromedp.Flag("disable-background-networking", true),
					chromedp.Flag("host-resolver-rules", "MAP * 127.0.0.1"))
			}
			if err != nil || got != assertion {
				t.Fatalf("expected the intact synthetic SAML response, got error %v and status %q", err, status.String())
			}
			if tc.path == "/popup" && (!strings.Contains(status.String(), "now watching a new sign-in tab") ||
				!strings.Contains(status.String(), `new-tab Tencent Cloud Document POST: "www.tencentcloud.com/zh/account/login/saml"`)) {
				t.Fatalf("popup diagnostic did not report its Tencent Cloud POST: %s", status.String())
			}
		})
	}
	if runtime.GOOS == "windows" && !windowsEdge {
		for _, compat := range []string{"", "RunAsInvoker"} {
			t.Run("native Edge (compat="+compat+")", func(t *testing.T) {
				if _, err := findBrowser("edge"); err != nil {
					t.Skip("Microsoft Edge is not installed")
				}
				t.Setenv("__COMPAT_LAYER", compat)
				ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
				defer cancel()
				got, err := fetchBrowserSAML(ctx, server.URL+"/submit", "edge", false, io.Discard)
				if err != nil || got != assertion {
					t.Fatalf("expected the intact synthetic SAML response, got error %v", err)
				}
				if got := os.Getenv("__COMPAT_LAYER"); got != compat {
					t.Fatal("Edge launch changed the CLI environment")
				}
			})
		}
	}
}

func TestBrowserPOSTDiagnosticReportsOnlyTencentDocumentDestinations(t *testing.T) {
	for _, tc := range []struct {
		target string
		kind   network.ResourceType
		want   string
	}{
		{"https://cloud.tencent.com/login/saml?token=private#hidden", network.ResourceTypeDocument, `Tencent Cloud Document POST: "cloud.tencent.com/login/saml" (matches a supported SAML capture endpoint)`},
		{"https://www.tencentcloud.com/login/saml", network.ResourceTypeXHR, `Tencent Cloud XHR POST: "www.tencentcloud.com/login/saml" (matches a supported SAML capture endpoint)`},
		{"https://www.tencentcloud.com/zh/account/login/saml", network.ResourceTypeDocument, `Tencent Cloud Document POST: "www.tencentcloud.com/zh/account/login/saml" (matches a supported SAML capture endpoint)`},
		{"https://sso.tencentcloud.com/login/choose?account=private", network.ResourceTypeDocument, `Tencent Cloud Document POST: "sso.tencentcloud.com/login/choose" (not a supported SAML capture endpoint)`},
		{"https://www.tencentcloud.com.evil.invalid/login/saml", network.ResourceTypeDocument, ""},
		{"https://cloud.tencent.com/login/saml", network.ResourceTypeXHR, `Tencent Cloud XHR POST: "cloud.tencent.com/login/saml" (matches a supported SAML capture endpoint)`},
	} {
		event := &network.EventRequestWillBeSent{Type: tc.kind, Request: &network.Request{
			Method: http.MethodPost, URL: tc.target,
			Headers:         network.Headers{"Cookie": "private"},
			PostDataEntries: []*network.PostDataEntry{{Bytes: "private"}},
		}}
		if got := browserPOSTDiagnostic(event); got != tc.want {
			t.Errorf("unexpected browser diagnostic: got %q; want %q", got, tc.want)
		}
	}
}

func TestBrowserSAMLFormIsScopedAndUnchanged(t *testing.T) {
	for _, tc := range []struct {
		method, target string
		accepted       bool
	}{
		{http.MethodPost, "https://cloud.tencent.com/login/saml?s_url=allowed", true},
		{http.MethodPost, "https://www.tencentcloud.com/login/saml", true},
		{http.MethodPost, "https://www.tencentcloud.com/zh/account/login/saml", true},
		{http.MethodPost, "https://cloud.tencent.com/zh/account/login/saml", false},
		{http.MethodPost, "https://www.tencentcloud.com/en/account/login/saml", false},
		{http.MethodGet, "https://cloud.tencent.com/login/saml", false},
		{http.MethodPost, "https://cloud.tencent.com.example.invalid/login/saml", false},
		{http.MethodPost, "https://cloud.tencent.com/login/saml/other", false},
		{http.MethodPost, "https://cloud.tencent.com:444/login/saml", false},
	} {
		if got := isSAMLPost(&network.Request{Method: tc.method, URL: tc.target}); got != tc.accepted {
			t.Errorf("unexpected SAML endpoint result for %s %s: %t", tc.method, tc.target, got)
		}
	}
	original := roleAssertion(readRole + "," + camProvider)
	form := url.Values{"SAMLResponse": {original}, "RelayState": {"ignored"}}.Encode()
	if got, err := assertionFromForm(form); err != nil || got != original {
		t.Fatalf("valid SAML form was not preserved: %v", err)
	}
	if _, err := assertionFromForm(form + "&SAMLResponse=duplicate"); err == nil {
		t.Error("accepted duplicate SAMLResponse fields")
	}
}

func TestFindBrowserDoesNotSubstituteAnExplicitChoice(t *testing.T) {
	dir := t.TempDir()
	var chrome, edge string
	switch runtime.GOOS {
	case "windows":
		chrome, edge = "chrome.exe", "msedge.exe"
		for _, key := range []string{"ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"} {
			t.Setenv(key, "")
		}
	case "linux":
		chrome, edge = "google-chrome", "microsoft-edge"
	default:
		t.Skip("test uses PATH-based browser discovery")
	}
	t.Setenv("PATH", dir)
	if err := os.WriteFile(filepath.Join(dir, chrome), nil, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := findBrowser("edge"); err == nil || !strings.Contains(err.Error(), `browser "edge" not found`) {
		t.Fatalf("expected an explicit Edge lookup to fail, got %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, edge), nil, 0700); err != nil {
		t.Fatal(err)
	}
	if path, err := findBrowser("edge"); err != nil || filepath.Base(path) != edge {
		t.Fatalf("expected Edge, got %q: %v", path, err)
	}
}

func TestBrowserStartupReasonDoesNotExposeRawDetails(t *testing.T) {
	const sensitive = "https://idp.example.invalid/private?token=synthetic-secret"
	for _, tc := range []struct {
		err  error
		want string
	}{
		{errors.New("chrome failed to start:\n" + sensitive), "browser exited"},
		{errors.New("websocket url timeout reached"), "timed out"},
		{&os.PathError{Op: "mkdir", Path: sensitive, Err: os.ErrPermission}, "denied access"},
		{&os.PathError{Op: "mkdir", Path: sensitive, Err: os.ErrNotExist}, "temporary browser profile"},
		{errors.New(sensitive), "could not launch or initialize"},
	} {
		if got := browserStartupReason(tc.err); !strings.Contains(got, tc.want) || strings.Contains(got, sensitive) {
			t.Errorf("unexpected startup message: %q, want %q without raw detail", got, tc.want)
		}
	}
}

func TestDiscoveryRejectsMismatchedProvider(t *testing.T) {
	bad := roleAssertion(readRole + ",qcs::cam::uin/456:saml-provider/Other")
	if _, err := discoverCAMRoles(bad); err == nil {
		t.Error("accepted CAM role and provider from different accounts")
	}
}
