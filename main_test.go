package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const sampleSAML = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"></samlp:Response>`

func TestVersionCommand(t *testing.T) {
	for _, arg := range []string{"version", "--version"} {
		var out, stderr bytes.Buffer
		code := run(context.Background(), []string{arg}, strings.NewReader(""), &out, &stderr, nil, profileStore{})
		if code != 0 || out.String() != "saml2tencentcloud dev\n" || stderr.Len() != 0 {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", arg, code, out.String(), stderr.String())
		}
	}
}

func TestLoginExchangesFileWithSTS(t *testing.T) {
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	samlFile := filepath.Join(home, "response.xml")
	raw := sampleSAML + "\r\n"
	if err := os.WriteFile(samlFile, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(time.Hour).Unix()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
		}
		for header, expected := range map[string]string{
			"Authorization": "SKIP", "Content-Type": "application/json", "X-TC-Action": "AssumeRoleWithSAML",
			"X-TC-Version": "2018-08-13", "X-TC-Region": "ap-guangzhou", "X-TC-Token": "",
		} {
			if got := r.Header.Get(header); got != expected {
				t.Errorf("%s = %q, want %q", header, got, expected)
			}
		}
		if stamp, err := strconv.ParseInt(r.Header.Get("X-TC-Timestamp"), 10, 64); err != nil || stamp <= 0 {
			t.Error("missing or malformed request timestamp")
		}
		var request map[string]any
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for key, expected := range map[string]any{
			"SAMLAssertion": base64.StdEncoding.EncodeToString([]byte(raw)), "RoleArn": "role", "PrincipalArn": "provider",
			"RoleSessionName": "test-session", "DurationSeconds": float64(1800),
		} {
			if request[key] != expected {
				t.Errorf("%s = %v, want %v", key, request[key], expected)
			}
		}
		fmt.Fprintf(w, `{"Response":{"Credentials":{"TmpSecretId":"test-id","TmpSecretKey":"test-key","Token":"test-token"},"ExpiredTime":%d}}`, expires)
	}))
	defer server.Close()
	client := newSTSClient(server.URL)
	client.http.Transport = server.Client().Transport
	var out, stderr bytes.Buffer
	args := []string{"login", "--role-arn", "role", "--principal-arn", "provider", "--region", "ap-guangzhou",
		"--session-name", "test-session", "--duration", "1800", "--saml-file", samlFile}
	if code := run(context.Background(), args, strings.NewReader(""), &out, &stderr, client.assumeRole, profileStore{dir: t.TempDir()}); code != 0 || stderr.Len() != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr.String())
	}
	if !strings.Contains(out.String(), `TCCLI profile "default"`) || strings.Contains(out.String(), "test-key") || strings.Contains(out.String(), "test-token") || strings.Contains(out.String(), "test-id") {
		t.Fatalf("expected a status without credentials, got %q", out.String())
	}
	path := filepath.Join(home, ".tccli", "default.credential")
	if !strings.Contains(out.String(), "Credential file: "+path+"\n") {
		t.Fatalf("expected the saved credential path, got %q", out.String())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(data, &got); err != nil || got["secretId"] != "test-id" || got["secretKey"] != "test-key" ||
		got["token"] != "test-token" || got["expiresAt"] != float64(expires) {
		t.Fatal("credential file does not contain the expected TCCLI fields")
	}
	config, err := os.ReadFile(filepath.Join(home, ".tccli", "default.configure"))
	var settings map[string]map[string]string
	if err != nil || json.Unmarshal(config, &settings) != nil || settings["_sys_param"]["region"] != "ap-guangzhou" || settings["_sys_param"]["output"] != "json" {
		t.Fatal("expected a companion TCCLI configuration")
	}
}

func TestExecSetsChildCredentialsAndReturnsChildStatus(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SAML2TENCENTCLOUD_TEST_CHILD", "1")
	t.Setenv("TENCENTCLOUD_SECRET_ID", "old-id")
	t.Setenv("TENCENTCLOUD_ROLE_ARN", "old-role")
	store := profileStore{dir: t.TempDir()}
	if err := store.save("work", profileSettings{RoleARN: "role", PrincipalARN: "provider", Region: "ap-guangzhou", SessionName: "exec-session"}); err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	args := []string{"exec", "--profile", "work", "--", executable, "-test.run=^TestCredentialChild$"}
	encoded := base64.RawStdEncoding.EncodeToString([]byte(sampleSAML))
	code := run(context.Background(), args, strings.NewReader(encoded+"\r\n"), &out, &stderr,
		func(_ context.Context, region string, request assumeRoleRequest) (credentials, error) {
			if request.Assertion != base64.StdEncoding.EncodeToString([]byte(sampleSAML)) {
				t.Fatal("base64 stdin did not preserve the XML")
			}
			if request.RoleARN != "role" || request.PrincipalARN != "provider" || request.SessionName != "exec-session" || region != "ap-guangzhou" {
				t.Fatal("exec did not apply the selected profile")
			}
			return credentials{SecretID: "test-id", SecretKey: "test-key", Token: "test-token"}, nil
		}, store)
	if code != 17 || out.String() != "child ok" || stderr.Len() != 0 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), stderr.String())
	}
	if os.Getenv("TENCENTCLOUD_SECRET_ID") != "old-id" {
		t.Fatal("parent credential changed")
	}
}

func TestCredentialChild(t *testing.T) {
	if os.Getenv("SAML2TENCENTCLOUD_TEST_CHILD") != "1" {
		return
	}
	if os.Getenv("TENCENTCLOUD_SECRET_ID") != "test-id" || os.Getenv("TENCENTCLOUD_SECRET_KEY") != "test-key" ||
		os.Getenv("TENCENTCLOUD_TOKEN") != "test-token" || os.Getenv("TENCENTCLOUD_ROLE_ARN") != "" {
		t.Fatal("unexpected child credential environment")
	}
	fmt.Print("child ok")
	os.Exit(17)
}

func TestLoginRejectsInvalidAssertionBeforeExchange(t *testing.T) {
	store := profileStore{dir: t.TempDir()}
	for _, saml := range []string{"<html>not an assertion</html>", strings.Repeat("a", maxAssertionSize+1)} {
		var out, stderr bytes.Buffer
		args := []string{"login", "--role-arn", "role", "--principal-arn", "provider", "--region", "ap-guangzhou"}
		code := run(context.Background(), args, strings.NewReader(saml), &out, &stderr,
			func(context.Context, string, assumeRoleRequest) (credentials, error) {
				t.Fatal("invalid assertion reached STS")
				return credentials{}, nil
			}, store)
		if code != 1 || out.Len() != 0 || stderr.Len() == 0 {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), stderr.String())
		}
	}
}
