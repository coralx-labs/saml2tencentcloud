package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func printCredentialSave(out io.Writer, profile, path string, expiration time.Time) {
	fmt.Fprintf(out, "Saved temporary credentials to TCCLI profile %q (expires %s).\n", profile, expiration.Format(time.RFC3339))
	fmt.Fprintln(out, "Credential file:", path)
}

const credentialOwner = "saml2tencentcloud"

var errUnmanagedCredentials = errors.New("TCCLI credential file is not managed by this tool; choose another --tccli-profile or use --overwrite-credentials to replace it")

type tccliCredentials struct {
	SecretID  string `json:"secretId"`
	SecretKey string `json:"secretKey"`
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expiresAt"`
	ManagedBy string `json:"managedBy"`
}

func encodeTCCLICredentials(out io.Writer, creds credentials) error {
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(tccliCredentials{
		SecretID: creds.SecretID, SecretKey: creds.SecretKey, Token: creds.Token,
		ExpiresAt: creds.ExpiredTime, ManagedBy: credentialOwner,
	})
}

func encodeTCCLIConfig(out io.Writer, region string) error {
	return json.NewEncoder(out).Encode(map[string]map[string]string{
		"_sys_param": {"region": region, "output": "json"},
	})
}

func tccliCredentialPath(name string) (string, error) {
	if err := validateProfileName(name); err != nil {
		return "", err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", errors.New("could not find the home directory for the TCCLI profile")
	}
	return filepath.Join(home, ".tccli", name+".credential"), nil
}

func checkCredentialDestination(path string, overwrite bool) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("check TCCLI credential file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("TCCLI credential destination is not a regular file")
	}
	if overwrite {
		return nil
	}
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open existing TCCLI credential file: %w", err)
	}
	defer file.Close()
	var metadata struct{ ManagedBy string }
	if json.NewDecoder(io.LimitReader(file, 64<<10)).Decode(&metadata) != nil || metadata.ManagedBy != credentialOwner {
		return errUnmanagedCredentials
	}
	return nil
}

func saveTCCLICredentials(path, region string, creds credentials, overwrite bool) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := checkCredentialDestination(path, overwrite); err != nil {
		return err
	}
	config := strings.TrimSuffix(path, ".credential") + ".configure"
	if err := ensureTCCLIConfig(config, region); err != nil {
		return fmt.Errorf("initialize TCCLI configuration: %w", err)
	}
	file, err := os.CreateTemp(dir, ".saml2tencentcloud-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err := restrictCredentialFile(file); err != nil {
		file.Close()
		return fmt.Errorf("restrict access to TCCLI credentials: %w", err)
	}
	if err := errors.Join(encodeTCCLICredentials(file, creds), file.Close()); err != nil {
		return err
	}
	if err := checkCredentialDestination(path, overwrite); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func ensureTCCLIConfig(path, region string) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := errors.Join(encodeTCCLIConfig(file, region), file.Close()); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}
