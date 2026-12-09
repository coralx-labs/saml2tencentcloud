package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/chromedp/cdproto/network"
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
	}{
		{"menu", "1\n", nil, readRole},
		{"explicit role", "", []string{"--role-arn", adminRole}, adminRole},
		{"reject an unlisted role", "", []string{"--role-arn", "qcs::cam::uin/123:roleName/Other"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, stderr bytes.Buffer
			args := append([]string{"login", "--profile", "work"}, tc.flags...)
			called := false
			code := runWithBrowser(context.Background(), args, strings.NewReader(tc.selection), &out, &stderr,
				func(_ context.Context, region string, req assumeRoleRequest) (credentials, error) {
					called = true
					if tc.wantRole == "" || req.RoleARN != tc.wantRole || req.PrincipalARN != camProvider || req.Assertion != assertion || region != "ap-guangzhou" {
						t.Fatal("unexpected STS exchange parameters")
					}
					return credentials{Token: "temporary-token"}, nil
				}, store, func(_ context.Context, gotURL string, _ io.Writer) (string, error) {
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
	args := []string{"login", "--profile", "work", "--saml-file", "-"}
	code := runWithBrowser(context.Background(), args, strings.NewReader(roleAssertion(readRole+","+camProvider)), &out, &stderr,
		func(_ context.Context, _ string, req assumeRoleRequest) (credentials, error) {
			if req.RoleARN != readRole || req.PrincipalARN != camProvider {
				t.Fatal("sole role was not selected from stdin")
			}
			return credentials{}, nil
		}, store, func(context.Context, string, io.Writer) (string, error) {
			t.Fatal("explicit SAML input opened the browser")
			return "", nil
		})
	if code != 0 || out.Len() == 0 || stderr.Len() != 0 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), stderr.String())
	}
}

func TestBrowserSAMLFormIsScopedAndUnchanged(t *testing.T) {
	for _, tc := range []struct {
		method, target string
		accepted       bool
	}{
		{http.MethodPost, "https://cloud.tencent.com/login/saml?s_url=allowed", true},
		{http.MethodPost, "https://www.tencentcloud.com/login/saml", true},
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
