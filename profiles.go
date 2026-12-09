package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	defaultProfileName = "default"
	maxProfileSize     = 32 << 10
)

var profileNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

type profileSettings struct {
	IDPURL       string `json:"idpUrl,omitempty"`
	RoleARN      string `json:"roleArn,omitempty"`
	PrincipalARN string `json:"principalArn,omitempty"`
	Region       string `json:"region"`
	SessionName  string `json:"sessionName,omitempty"`
	Duration     int    `json:"durationSeconds,omitempty"`
}

func defaultSettings() profileSettings {
	return profileSettings{SessionName: "saml2tencentcloud"}
}

func (p *profileSettings) bindFlags(flags *flag.FlagSet) {
	flags.StringVar(&p.IDPURL, "idp-url", p.IDPURL, "HTTPS sign-in URL for the IdP's Tencent Cloud SAML app")
	flags.StringVar(&p.RoleARN, "role-arn", p.RoleARN, "Tencent Cloud CAM role ARN (optional with an IdP URL)")
	flags.StringVar(&p.PrincipalARN, "principal-arn", p.PrincipalARN, "Tencent Cloud CAM SAML provider ARN (optional with an IdP URL)")
	flags.StringVar(&p.Region, "region", p.Region, "Tencent Cloud STS region")
	flags.StringVar(&p.SessionName, "session-name", p.SessionName, "STS role session name")
	flags.IntVar(&p.Duration, "duration", p.Duration, "Requested lifetime in seconds (0 uses the STS default, max 43200)")
}

func (p *profileSettings) applyFlags(flags *flag.FlagSet, values profileSettings) {
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "idp-url":
			p.IDPURL = values.IDPURL
		case "role-arn":
			p.RoleARN = values.RoleARN
		case "principal-arn":
			p.PrincipalARN = values.PrincipalARN
		case "region":
			p.Region = values.Region
		case "session-name":
			p.SessionName = values.SessionName
		case "duration":
			p.Duration = values.Duration
		}
	})
}

func (p profileSettings) validate() error {
	if p.IDPURL != "" {
		if err := validateIDPURL(p.IDPURL); err != nil {
			return err
		}
	} else {
		if strings.TrimSpace(p.RoleARN) == "" {
			return errors.New("--role-arn must not be empty without an IdP URL")
		}
		if strings.TrimSpace(p.PrincipalARN) == "" {
			return errors.New("--principal-arn must not be empty without an IdP URL")
		}
	}
	for _, required := range []struct{ name, value string }{
		{"region", p.Region}, {"session-name", p.SessionName},
	} {
		if strings.TrimSpace(required.value) == "" {
			return fmt.Errorf("--%s must not be empty", required.name)
		}
	}
	if p.Duration < 0 || p.Duration > 43200 {
		return errors.New("--duration must be between 0 and 43200 seconds")
	}
	return nil
}

type profileStore struct{ dir string }

func userProfiles() profileStore {
	root, err := os.UserConfigDir()
	if err != nil {
		return profileStore{}
	}
	return profileStore{dir: filepath.Join(root, "saml2tencentcloud", "profiles")}
}

func validateProfileName(name string) error {
	if !profileNamePattern.MatchString(name) {
		return errors.New("profile name must start with a lowercase ASCII letter or digit and contain at most 64 lowercase letters, digits, hyphens, or underscores")
	}
	return nil
}

func (s profileStore) path(name string) (string, error) {
	if err := validateProfileName(name); err != nil {
		return "", err
	}
	if s.dir == "" {
		return "", errors.New("could not locate the user configuration directory")
	}
	return filepath.Join(s.dir, "profile-"+name+".json"), nil
}

func (s profileStore) load(name string) (profileSettings, bool, error) {
	settings := defaultSettings()
	path, err := s.path(name)
	if err != nil {
		return settings, false, err
	}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return settings, false, nil
	}
	if err != nil {
		return settings, false, fmt.Errorf("open profile %q: %w", name, err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxProfileSize+1))
	if err != nil {
		return settings, false, fmt.Errorf("read profile %q: %w", name, err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if len(data) > maxProfileSize || !bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) ||
		decoder.Decode(&settings) != nil || decoder.Decode(new(any)) != io.EOF {
		return settings, false, fmt.Errorf("profile %q must be a single valid JSON settings object", name)
	}
	return settings, true, nil
}

func (s profileStore) save(name string, settings profileSettings) error {
	path, err := s.path(name)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	if len(data)+1 > maxProfileSize {
		return errors.New("profile exceeds 32 KiB")
	}
	if err := os.MkdirAll(s.dir, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(s.dir, ".profile-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(append(data, '\n'))
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(file.Name(), path)
}

func runProfiles(args []string, out io.Writer, store profileStore) (int, error) {
	const help = "Usage: saml2tencentcloud profiles [list | show [name]]"
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprintln(out, help)
		return 0, nil
	}
	if len(args) == 0 || (len(args) == 1 && args[0] == "list") {
		if store.dir == "" {
			return 1, errors.New("could not locate the user configuration directory")
		}
		entries, err := os.ReadDir(store.dir)
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		if err != nil {
			return 1, fmt.Errorf("list profiles: %w", err)
		}
		for _, entry := range entries {
			name, prefixed := strings.CutPrefix(entry.Name(), "profile-")
			name, suffixed := strings.CutSuffix(name, ".json")
			if prefixed && suffixed && entry.Type().IsRegular() && profileNamePattern.MatchString(name) {
				fmt.Fprintln(out, name)
			}
		}
		return 0, nil
	}
	if args[0] != "show" || len(args) > 2 {
		return 2, errors.New(help)
	}
	name := defaultProfileName
	if len(args) == 2 {
		name = args[1]
	}
	if err := validateProfileName(name); err != nil {
		return 2, err
	}
	settings, found, err := store.load(name)
	if err != nil {
		return 1, err
	}
	if !found {
		return 1, fmt.Errorf("profile %q not found", name)
	}
	if settings.IDPURL != "" {
		u, err := url.Parse(settings.IDPURL)
		if err != nil || u.Hostname() == "" || u.Scheme != "https" {
			settings.IDPURL = "[redacted invalid URL]"
		} else {
			u.User, u.RawQuery, u.Fragment, u.RawFragment, u.ForceQuery = nil, "", "", "", false
			settings.IDPURL = u.String()
		}
	}
	path, err := store.path(name)
	if err != nil {
		return 1, err
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return 1, fmt.Errorf("resolve profile file path: %w", err)
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(struct {
		ConfigPath string `json:"configPath"`
		profileSettings
	}{path, settings}); err != nil {
		return 1, errors.New("could not write profile settings")
	}
	return 0, nil
}

func promptProfile(input io.Reader, output io.Writer, p *profileSettings) error {
	scanner := bufio.NewScanner(input)
	prompt := func(label, current string) (string, error) {
		if current == "" {
			fmt.Fprintf(output, "%s: ", label)
		} else {
			fmt.Fprintf(output, "%s [%q]: ", label, current)
		}
		if !scanner.Scan() {
			if err := scanner.Err(); err != nil {
				return "", fmt.Errorf("read profile settings: %w", err)
			}
			return "", errors.New("profile configuration canceled: unexpected end of input")
		}
		if value := strings.TrimSpace(scanner.Text()); value != "" {
			return value, nil
		}
		return current, nil
	}
	for _, field := range []struct {
		label string
		value *string
	}{
		{"IdP app URL (optional for file/stdin sign-in)", &p.IDPURL},
		{"CAM role ARN (optional with an IdP URL)", &p.RoleARN}, {"CAM SAML provider ARN (optional with an IdP URL)", &p.PrincipalARN},
		{"STS region", &p.Region}, {"Session name", &p.SessionName},
	} {
		value, err := prompt(field.label, *field.value)
		if err != nil {
			return err
		}
		*field.value = value
	}
	value, err := prompt("Session duration in seconds (0 uses the STS default)", strconv.Itoa(p.Duration))
	if err != nil {
		return err
	}
	p.Duration, err = strconv.Atoi(value)
	if err != nil {
		return errors.New("session duration must be an integer")
	}
	return nil
}

func runConfigure(args []string, stdin io.Reader, stdout, stderr io.Writer, store profileStore) (int, error) {
	flags := commandFlags("configure")
	name := flags.String("profile", defaultProfileName, "Name of the profile to save")
	overrides := defaultSettings()
	overrides.bindFlags(flags)
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, "Usage: saml2tencentcloud configure [flags]\nOmit settings flags to enter or update them interactively.")
		flags.SetOutput(stdout)
		flags.PrintDefaults()
		return 0, nil
	} else if err != nil || flags.NArg() != 0 {
		return 2, errors.New("invalid flags; see configure --help")
	}
	if err := validateProfileName(*name); err != nil {
		return 2, err
	}
	settings, _, err := store.load(*name)
	if err != nil {
		return 1, err
	}
	interactive := true
	flags.Visit(func(f *flag.Flag) {
		if f.Name != "profile" {
			interactive = false
		}
	})
	if interactive {
		if err := promptProfile(stdin, stderr, &settings); err != nil {
			return 1, err
		}
	} else {
		settings.applyFlags(flags, overrides)
	}
	if err := settings.validate(); err != nil {
		return 2, err
	}
	if err := store.save(*name, settings); err != nil {
		return 1, fmt.Errorf("save profile %q: %w", *name, err)
	}
	fmt.Fprintf(stdout, "Saved profile %q.\n", *name)
	return 0, nil
}
