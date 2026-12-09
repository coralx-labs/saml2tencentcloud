package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestListAndShowSavedProfiles(t *testing.T) {
	store := profileStore{dir: t.TempDir()}
	settings := defaultSettings()
	settings.IDPURL = "https://idp.example.invalid/entra-app?token=synthetic-secret#private-fragment"
	settings.Region = "ap-guangzhou"
	for _, name := range []string{"work", "default"} {
		if err := store.save(name, settings); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"profiles", "list"}, 0, "default\nwork\n"},
		{[]string{"profiles", "show"}, 0, `"idpUrl": "https://idp.example.invalid/entra-app"`},
		{[]string{"profiles", "show", "work"}, 0, `"region": "ap-guangzhou"`},
		{[]string{"profiles", "show", "missing"}, 1, `profile "missing" not found`},
		{[]string{"profiles", "show", "../work"}, 2, "profile name must start"},
	} {
		var out, stderr bytes.Buffer
		code := run(context.Background(), tc.args, strings.NewReader(""), &out, &stderr, nil, store)
		if code != tc.code || !strings.Contains(out.String()+stderr.String(), tc.want) ||
			strings.Contains(out.String(), "synthetic-secret") || strings.Contains(out.String(), "private-fragment") {
			t.Fatalf("args %v: exit %d, stdout %q, stderr %q", tc.args, code, &out, &stderr)
		}
		if code == 0 && tc.args[1] == "show" {
			name := "default"
			if len(tc.args) == 3 {
				name = tc.args[2]
			}
			var view struct{ ConfigPath string }
			wantPath := filepath.Join(store.dir, "profile-"+name+".json")
			if err := json.Unmarshal(out.Bytes(), &view); err != nil || view.ConfigPath != wantPath {
				t.Fatalf("configPath = %q, want %q (JSON error: %v)", view.ConfigPath, wantPath, err)
			}
		}
	}
}

func TestConfigureInteractiveDefaultProfileForLogin(t *testing.T) {
	store := profileStore{dir: t.TempDir()}
	var out, stderr bytes.Buffer
	ctx := context.Background()
	role := "qcs::cam::uin/123456789:roleName/ReadOnly"
	provider := "qcs::cam::uin/123456789:saml-provider/CorporateIdP"
	input := strings.Join([]string{"", role, provider, "ap-guangzhou", "work-session", "1800"}, "\n")
	if code := run(ctx, []string{"configure"}, strings.NewReader(input), &out, &stderr, nil, store); code != 0 {
		t.Fatalf("configure returned %d: %s", code, &stderr)
	}

	out.Reset()
	stderr.Reset()
	args := []string{"login", "--json", "--region", "ap-shanghai", "--duration", "0"}
	called := false
	code := run(ctx, args, strings.NewReader(sampleSAML), &out, &stderr,
		func(_ context.Context, region string, req assumeRoleRequest) (credentials, error) {
			called = true
			if req.RoleARN != role || req.PrincipalARN != provider || req.SessionName != "work-session" {
				t.Fatal("login did not use the saved default profile")
			}
			if region != "ap-shanghai" || req.Duration != 0 {
				t.Fatal("explicit flags did not override the saved profile")
			}
			return credentials{Token: "temporary-result-token"}, nil
		}, store)
	if code != 0 || !called || stderr.Len() != 0 {
		t.Fatalf("login returned %d, exchange called %t, stderr %q", code, called, stderr.String())
	}
	path, err := store.path(defaultProfileName)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	encodedAssertion := base64.StdEncoding.EncodeToString([]byte(sampleSAML))
	if bytes.Contains(data, []byte("temporary-result-token")) || bytes.Contains(data, []byte(encodedAssertion)) {
		t.Fatal("profile persisted a credential or assertion")
	}
}

func TestConfigureFlagsUpdateNamedProfileWithoutPrompting(t *testing.T) {
	store := profileStore{dir: t.TempDir()}
	var out, stderr bytes.Buffer
	for _, args := range [][]string{
		{"configure", "--profile", "work", "--role-arn", "role", "--principal-arn", "provider", "--region", "ap-guangzhou", "--duration", "1800"},
		{"configure", "--profile", "work", "--region", "ap-shanghai"},
	} {
		if code := run(context.Background(), args, strings.NewReader(""), &out, &stderr, nil, store); code != 0 || stderr.Len() != 0 {
			t.Fatalf("configure returned %d, stderr %q", code, stderr.String())
		}
	}
	p, found, err := store.load("work")
	if err != nil || !found || p.RoleARN != "role" || p.PrincipalARN != "provider" || p.Region != "ap-shanghai" || p.Duration != 1800 {
		t.Fatalf("unexpected updated profile: %+v, found %t, error %v", p, found, err)
	}
}

func TestProfileSelectionErrorsAndBypass(t *testing.T) {
	store := profileStore{dir: t.TempDir()}
	path, err := store.path(defaultProfileName)
	if err != nil {
		t.Fatal(err)
	}
	const manual = "manual-role"
	if err := os.WriteFile(path, []byte(`{"unexpected":"value"}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"login", "--profile", "missing"}, 1, `profile "missing" not found`},
		{[]string{"configure", "--profile", "../outside"}, 2, "profile name must start"},
		{[]string{"login"}, 1, "single valid JSON"},
		{[]string{"login", "--profile", "default", "--no-profile"}, 2, "cannot be combined"},
		{[]string{"login", "--json", "--no-profile", "--role-arn", manual, "--principal-arn", "provider", "--region", "ap-guangzhou"}, 0, ""},
	} {
		var out, stderr bytes.Buffer
		called := false
		code := run(context.Background(), tc.args, strings.NewReader(sampleSAML), &out, &stderr,
			func(_ context.Context, _ string, req assumeRoleRequest) (credentials, error) {
				called = true
				if tc.code != 0 || req.RoleARN != manual {
					t.Fatal("unexpected exchange with profile bypass")
				}
				return credentials{}, nil
			}, store)
		if code != tc.code || called != (tc.code == 0) || !strings.Contains(stderr.String(), tc.want) {
			t.Fatalf("args %v: exit %d, exchange called %t, stderr %q", tc.args, code, called, stderr.String())
		}
	}
}
