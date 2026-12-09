package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestWSLOptionalDistro(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"--wsl"}, nil},
		{[]string{"--wsl", "--profile", "work"}, nil},
		{[]string{"--wsl", "Ubuntu"}, []string{"--distribution", "Ubuntu"}},
		{[]string{"--wsl=Ubuntu-24.04"}, []string{"--distribution", "Ubuntu-24.04"}},
	} {
		flags := commandFlags("login")
		wsl := flags.String("wsl", "", "")
		flags.String("profile", "", "")
		if err := flags.Parse(normalizeLoginFlags(tc.args, flags)); err != nil || flags.NArg() != 0 {
			t.Fatalf("parse %v: %v", tc.args, err)
		}
		got, err := wslImportArgs(*wsl, "work")
		want := append(tc.want, "--exec", "/bin/sh", "-c", wslCredentialWriter, "saml2tencentcloud-wsl", "work")
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("args %v: got %v, want %v (%v)", tc.args, got, want, err)
		}
	}
}

func TestWSLTransferUsesChildStdin(t *testing.T) {
	var shell func(string, ...string) *exec.Cmd
	switch {
	case runtime.GOOS == "linux":
		shell = func(script string, args ...string) *exec.Cmd {
			return exec.Command("/bin/sh", append([]string{"-c", script, "test"}, args...)...)
		}
	case runtime.GOOS == "windows" && os.Getenv("SAML2TENCENTCLOUD_WSL_TEST") == "1":
		shell = func(script string, args ...string) *exec.Cmd {
			return exec.Command("wsl.exe", append([]string{"--exec", "/bin/sh", "-c", script, "test"}, args...)...)
		}
	default:
		t.Skip("requires Linux or opt-in WSL testing")
	}
	expires := time.Now().UTC().Truncate(time.Second).Add(time.Hour)
	creds := credentials{SecretID: "test-id", SecretKey: "test-key", Token: "test-token", Expiration: expires, ExpiredTime: expires.Unix()}
	const setup = `set -eu
HOME=$(mktemp -d)
export HOME
trap 'rm -rf -- "$HOME"' EXIT
mkdir "$HOME/.tccli"
if [ "$1" = unmanaged ]; then printf '%s\n' '{"secretId":"unmanaged"}' > "$HOME/.tccli/work.credential"; fi
printf '%s\n' 'existing configuration' > "$HOME/.tccli/work.configure"
set +e
/bin/sh -c "$2" writer work
code=$?
set -e
[ "$(cat "$HOME/.tccli/work.configure")" = 'existing configuration' ] || exit 1
if [ "$1" = unmanaged ]; then
    [ "$code" -eq 3 ] && grep -Fxq '{"secretId":"unmanaged"}' "$HOME/.tccli/work.credential" || exit 1
    exit 3
fi
[ "$code" -eq 0 ]
file="$HOME/.tccli/work.credential"
[ "$(stat -c %a "$file")" = 600 ]
grep -Fxq '  "secretKey": "test-key",' "$file"
grep -Fxq '  "token": "test-token",' "$file"
grep -Fxq "  \"expiresAt\": $3," "$file"
`
	path, err := transferToWSL(shell(setup, "new", wslCredentialWriter, strconv.FormatInt(creds.ExpiredTime, 10)), "ap-guangzhou", creds)
	if err != nil || !strings.HasSuffix(path, "/.tccli/work.credential") {
		t.Fatalf("expected the Linux credential path, got %q: %v", path, err)
	}
	if _, err := transferToWSL(shell(setup, "unmanaged", wslCredentialWriter), "ap-guangzhou", creds); err == nil || !strings.Contains(err.Error(), "not managed") {
		t.Fatalf("expected unmanaged credentials refusal, got %v", err)
	}
}

func TestImportTemporaryCredentials(t *testing.T) {
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".tccli", "work.credential")
	now := time.Now().UTC().Truncate(time.Second)
	creds := func(expires time.Time) *bytes.Reader {
		t.Helper()
		payload, err := json.Marshal(credentialTransfer{"ap-guangzhou", credentials{
			SecretID: "test-id", SecretKey: "test-key", Token: "test-token", Expiration: expires, ExpiredTime: expires.Unix(),
		}})
		if err != nil {
			t.Fatal(err)
		}
		return bytes.NewReader(payload)
	}
	original := []byte(`{"secretId":"unmanaged"}`)
	for _, tc := range []struct {
		name string
		in   io.Reader
		code int
		want string
	}{
		{"malformed", strings.NewReader(`{"secretKey":"test-key"}`), 1, "invalid temporary credential transfer"},
		{"expired", creds(now.Add(-time.Hour)), 1, "expired"},
		{"valid", creds(now.Add(time.Hour)), 0, "Saved temporary credentials"},
		{"unmanaged", creds(now.Add(time.Hour)), importDestinationRefused, "not managed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "unmanaged" {
				if err := os.WriteFile(path, original, 0600); err != nil {
					t.Fatal(err)
				}
			}
			var out, stderr bytes.Buffer
			code := run(context.Background(), []string{"import-credentials", "--tccli-profile", "work"}, tc.in, &out, &stderr, nil, profileStore{})
			messages := out.String() + stderr.String()
			if code != tc.code || !strings.Contains(messages, tc.want) || strings.Contains(messages, "test-key") || strings.Contains(messages, "test-token") {
				t.Fatalf("unexpected result with exit %d: %s", code, messages)
			}
			data, err := os.ReadFile(path)
			switch tc.name {
			case "valid":
				var saved tccliCredentials
				if err != nil || json.Unmarshal(data, &saved) != nil || saved.SecretID != "test-id" || saved.SecretKey != "test-key" || saved.Token != "test-token" {
					t.Fatal("import did not save temporary TCCLI credentials")
				}
			case "unmanaged":
				if err != nil || !bytes.Equal(data, original) {
					t.Fatal("import changed an unmanaged credential file")
				}
			default:
				if !os.IsNotExist(err) {
					t.Fatal("invalid import wrote a credential file")
				}
			}
		})
	}
}
