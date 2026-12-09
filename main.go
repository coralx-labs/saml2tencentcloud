package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime/debug"
	"strings"
)

const usage = `Usage:
  saml2tencentcloud configure [flags]
  saml2tencentcloud login [flags]
  saml2tencentcloud exec [flags] -- command [args...]
  saml2tencentcloud version

configure saves named profiles containing non-secret Tencent Cloud settings.
login writes temporary credentials as JSON to stdout.
exec passes temporary credentials to a child process without writing them to disk.
Use 'saml2tencentcloud <command> --help' to see available flags.`

// Set by the linker when packaging a tagged release.
var version string

func cliVersion() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	client := newSTSClient(stsEndpoint)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr, client.assumeRole, userProfiles())
	cancel()
	os.Exit(code)
}

type exchangeFunc func(context.Context, string, assumeRoleRequest) (credentials, error)

func commandFlags(name string) *flag.FlagSet {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.Usage = func() {}
	return flags
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, exchange exchangeFunc, store profileStore) int {
	return runWithBrowser(ctx, args, stdin, stdout, stderr, exchange, store, fetchBrowserSAML)
}

func runWithBrowser(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, exchange exchangeFunc, store profileStore, browser browserLoginFunc) int {
	fail := func(code int, err error) int {
		fmt.Fprintln(stderr, "saml2tencentcloud:", err)
		return code
	}
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	switch args[0] {
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, usage)
		return 0
	case "version", "--version":
		if len(args) != 1 {
			return fail(2, errors.New("usage: saml2tencentcloud version"))
		}
		fmt.Fprintln(stdout, "saml2tencentcloud", cliVersion())
		return 0
	case "configure":
		code, err := runConfigure(args[1:], stdin, stdout, stderr, store)
		if err != nil {
			return fail(code, err)
		}
		return code
	case "login", "exec":
	default:
		return fail(2, errors.New("expected configure, login, exec, or version; see --help"))
	}

	flags := commandFlags(args[0])
	overrides := defaultSettings()
	overrides.bindFlags(flags)
	name := flags.String("profile", defaultProfileName, "Named profile to load")
	noProfile := flags.Bool("no-profile", false, "Ignore saved profiles and use explicit flags")
	assertionFile := flags.String("saml-file", "-", "Use a SAML file instead of browser sign-in; '-' reads stdin")

	options := args[1:]
	var command []string
	if args[0] == "exec" {
		for i, arg := range options {
			if arg == "--" {
				options, command = options[:i], options[i+1:]
				break
			}
		}
	}
	if err := flags.Parse(options); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, usage)
		flags.SetOutput(stdout)
		flags.PrintDefaults()
		return 0
	} else if err != nil || flags.NArg() != 0 {
		return fail(2, errors.New("invalid flags; see command --help"))
	}
	if args[0] == "exec" && (len(command) == 0 || command[0] == "") {
		return fail(2, errors.New("exec requires -- followed by a command"))
	}
	var explicitProfile, explicitSAML bool
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "profile":
			explicitProfile = true
		case "saml-file":
			explicitSAML = true
		}
	})
	if *noProfile && explicitProfile {
		return fail(2, errors.New("--no-profile cannot be combined with --profile"))
	}
	settings := defaultSettings()
	if !*noProfile && (store.dir != "" || explicitProfile) {
		if err := validateProfileName(*name); err != nil {
			return fail(2, err)
		}
		var found bool
		var err error
		settings, found, err = store.load(*name)
		if err != nil {
			return fail(1, err)
		}
		if explicitProfile && !found {
			return fail(1, fmt.Errorf("profile %q not found; run saml2tencentcloud configure --profile %s", *name, *name))
		}
	}
	settings.applyFlags(flags, overrides)
	if err := settings.validate(); err != nil {
		return fail(2, err)
	}
	if strings.TrimSpace(*assertionFile) == "" {
		return fail(2, errors.New("--saml-file must not be empty"))
	}

	var child *exec.Cmd
	if len(command) > 0 {
		child = exec.CommandContext(ctx, command[0], command[1:]...)
		if child.Err != nil {
			return fail(1, fmt.Errorf("find child command: %w", child.Err))
		}
	}
	inBrowser := settings.IDPURL != "" && !explicitSAML
	var assertion string
	var err error
	if inBrowser {
		assertion, err = browser(ctx, settings.IDPURL, stderr)
	} else {
		assertion, err = readAssertion(*assertionFile, stdin)
	}
	if err != nil {
		return fail(1, err)
	}
	role := camRole{strings.TrimSpace(settings.RoleARN), strings.TrimSpace(settings.PrincipalARN)}
	if inBrowser || role.roleARN == "" || role.principalARN == "" {
		roles, err := discoverCAMRoles(assertion)
		if err != nil {
			return fail(1, err)
		}
		var input io.Reader
		if inBrowser || *assertionFile != "-" {
			input = rolePromptInput(stdin)
		}
		role, err = selectCAMRole(roles, role.roleARN, role.principalARN, input, stderr)
		if err != nil {
			return fail(1, err)
		}
	}
	creds, err := exchange(ctx, settings.Region, assumeRoleRequest{
		Assertion: assertion, RoleARN: role.roleARN, PrincipalARN: role.principalARN,
		SessionName: settings.SessionName, Duration: settings.Duration,
	})
	if err != nil {
		return fail(1, err)
	}
	if child == nil {
		if err := json.NewEncoder(stdout).Encode(creds); err != nil {
			return fail(1, errors.New("could not write credential output"))
		}
		return 0
	}

	child.Env = credentialEnv(child.Environ(), creds)
	child.Stdin, child.Stdout, child.Stderr = stdin, stdout, stderr
	if err := child.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() >= 0 {
			return exit.ExitCode()
		}
		return fail(1, fmt.Errorf("run child command: %w", err))
	}
	return 0
}

func rolePromptInput(stdin io.Reader) io.Reader {
	if file, ok := stdin.(*os.File); ok {
		if info, err := file.Stat(); err != nil || info.Mode()&os.ModeCharDevice == 0 {
			return nil
		}
	}
	return stdin
}

func credentialEnv(parent []string, creds credentials) []string {
	env := make([]string, 0, len(parent)+3)
	for _, entry := range parent {
		key, _, _ := strings.Cut(entry, "=")
		switch strings.ToUpper(key) {
		case "TENCENTCLOUD_SECRET_ID", "TENCENTCLOUD_SECRET_KEY", "TENCENTCLOUD_TOKEN",
			"TENCENTCLOUD_ROLE_ARN", "TENCENTCLOUD_ROLE_SESSION_NAME",
			"TKE_REGION", "TKE_PROVIDER_ID", "TKE_WEB_IDENTITY_TOKEN_FILE", "TKE_ROLE_ARN":
			// These settings can override the credentials when a child uses a provider chain.
			continue
		}
		env = append(env, entry)
	}
	return append(env, "TENCENTCLOUD_SECRET_ID="+creds.SecretID,
		"TENCENTCLOUD_SECRET_KEY="+creds.SecretKey, "TENCENTCLOUD_TOKEN="+creds.Token)
}
