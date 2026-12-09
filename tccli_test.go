package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoginConfirmsReplacingUnmanagedDefaultCredentials(t *testing.T) {
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".tccli")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "default.credential")
	const original = `{"type":"sso"}`
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	pipe, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pipe.Close()
	if _, err := io.WriteString(writer, "yes\n"+sampleSAML); err != nil {
		writer.Close()
		t.Fatal(err)
	}
	writer.Close()
	for _, tc := range []struct {
		name string
		in   io.Reader
		want string
		ok   bool
	}{
		{"declined", strings.NewReader("\n"), "login canceled", false},
		{"not a terminal", pipe, "--overwrite-credentials", false},
		{"confirmed", strings.NewReader("yes\n" + sampleSAML), "Saved temporary credentials", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, stderr bytes.Buffer
			called := false
			args := []string{"login", "--role-arn", "role", "--principal-arn", "provider", "--region", "ap-guangzhou"}
			code := run(context.Background(), args, tc.in, &out, &stderr,
				func(context.Context, string, assumeRoleRequest) (credentials, error) {
					called = true
					return credentials{SecretID: "test-id", SecretKey: "test-key", Token: "test-token"}, nil
				}, profileStore{})
			if (code == 0) != tc.ok || called != tc.ok || !strings.Contains(out.String()+stderr.String(), tc.want) {
				t.Fatalf("exit %d, exchange called %t, stdout %q, stderr %q", code, called, &out, &stderr)
			}
			data, err := os.ReadFile(path)
			if err != nil || (string(data) == original) == tc.ok {
				t.Fatalf("unexpected credential file state: %v", err)
			}
		})
	}
}

func TestLoginProtectsExistingTCCLIProfile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".tccli")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "work.credential")
	config := filepath.Join(dir, "work.configure")
	const old = `{"type":"sso","secretId":"unmanaged"}`
	const existingConfig = `{"_sys_param":{"region":"ap-shanghai","output":"table"}}`
	for name, data := range map[string]string{path: old, config: existingConfig} {
		if err := os.WriteFile(name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	store := profileStore{dir: t.TempDir()}
	args := []string{"login", "--tccli-profile", "work", "--role-arn", "role", "--principal-arn", "provider", "--region", "ap-guangzhou"}
	var out, stderr bytes.Buffer
	calls := 0
	exchange := func(context.Context, string, assumeRoleRequest) (credentials, error) {
		calls++
		return credentials{SecretID: "test-id", SecretKey: "test-key", Token: "test-token"}, nil
	}
	login := func(flags ...string) int {
		out.Reset()
		stderr.Reset()
		return run(context.Background(), append(args, flags...), strings.NewReader(sampleSAML), &out, &stderr, exchange, store)
	}
	if code := login(); code != 1 || calls != 0 || !strings.Contains(stderr.String(), "--overwrite-credentials") {
		t.Fatalf("expected refusal before STS, got exit %d: %s", code, &stderr)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != old {
		t.Fatal("existing unmanaged credential file changed")
	}
	if code := login("--overwrite-credentials"); code != 0 {
		t.Fatalf("explicit overwrite: exit %d: %s", code, &stderr)
	}
	if code := login(); code != 0 || calls != 2 {
		t.Fatalf("managed refresh: exit %d: %s", code, &stderr)
	}
	if data, err := os.ReadFile(config); err != nil || string(data) != existingConfig {
		t.Fatal("existing TCCLI configuration changed")
	}
	if _, err := os.Stat(filepath.Join(dir, "default.credential")); !os.IsNotExist(err) {
		t.Fatal("named destination touched default credentials")
	}
}
