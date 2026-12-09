package main

import (
	"bufio"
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
  saml2tencentcloud profiles [list | show [name]]
  saml2tencentcloud login [flags]
  saml2tencentcloud import-credentials [flags]
  saml2tencentcloud exec [flags] -- command [args...]
  saml2tencentcloud version

configure saves named profiles containing non-secret Tencent Cloud settings.
login saves temporary credentials to the TCCLI credential file.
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
	case "profiles":
		code, err := runProfiles(args[1:], stdout, store)
		if err != nil {
			return fail(code, err)
		}
		return code
	case "import-credentials":
		code, err := importCredentials(args[1:], stdin, stdout)
		if err != nil {
			return fail(code, err)
		}
		return code
	case "login", "exec":
	default:
		return fail(2, errors.New("unknown command; see --help"))
	}

	flags := commandFlags(args[0])
	overrides := defaultSettings()
	overrides.bindFlags(flags)
	name := flags.String("profile", defaultProfileName, "Named profile to load")
	noProfile := flags.Bool("no-profile", false, "Ignore saved profiles and use explicit flags")
	browserChoice := flags.String("browser", defaultBrowser(), "Browser for sign-in: auto, edge, chrome, chromium, or windows-edge (WSL only)")
	browserDiagnostics := flags.Bool("browser-diagnostics", false, "Report Tencent Cloud form destinations and new browser tabs without logging credentials")
	assertionFile := flags.String("saml-file", "-", "Use a SAML file instead of browser sign-in; '-' reads stdin")
	var tccliProfile, wslDistro string
	var overwriteCredentials, jsonOutput bool
	if args[0] == "login" {
		flags.StringVar(&tccliProfile, "tccli-profile", defaultProfileName, "TCCLI profile to write (separate from --profile)")
		flags.BoolVar(&overwriteCredentials, "overwrite-credentials", false, "Replace an existing TCCLI credential file not managed by this tool")
		flags.BoolVar(&jsonOutput, "json", false, "Write credentials to stdout instead of saving them (secrets in output)")
		flags.StringVar(&wslDistro, "wsl", "", "Also save credentials inside WSL; omit the value for the default distribution")
	}

	options := args[1:]
	if args[0] == "login" {
		options = normalizeLoginFlags(options, flags)
	}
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
	if !validBrowser(*browserChoice) {
		return fail(2, errors.New("--browser must be auto, edge, chrome, chromium, or windows-edge"))
	}
	if args[0] == "exec" && (len(command) == 0 || command[0] == "") {
		return fail(2, errors.New("exec requires -- followed by a command"))
	}
	explicit := make(map[string]bool)
	flags.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	var wslImport *exec.Cmd
	if explicit["wsl"] {
		if jsonOutput {
			return fail(2, errors.New("--wsl cannot be combined with --json"))
		}
		var err error
		wslImport, err = prepareWSLImport(ctx, wslDistro, tccliProfile)
		if err != nil {
			return fail(2, err)
		}
	}
	if *noProfile && explicit["profile"] {
		return fail(2, errors.New("--no-profile cannot be combined with --profile"))
	}
	settings := defaultSettings()
	if !*noProfile && (store.dir != "" || explicit["profile"]) {
		if err := validateProfileName(*name); err != nil {
			return fail(2, err)
		}
		var found bool
		var err error
		settings, found, err = store.load(*name)
		if err != nil {
			return fail(1, err)
		}
		if explicit["profile"] && !found {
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

	var credentialPath string
	if args[0] == "login" && !jsonOutput {
		var err error
		credentialPath, err = tccliCredentialPath(tccliProfile)
		if err != nil {
			return fail(2, err)
		}
		if err := checkCredentialDestination(credentialPath, overwriteCredentials); err != nil {
			input := rolePromptInput(stdin)
			if !errors.Is(err, errUnmanagedCredentials) || explicit["tccli-profile"] || explicit["overwrite-credentials"] || input == nil {
				return fail(1, err)
			}
			reader := bufio.NewReaderSize(input, 128)
			fmt.Fprint(stderr, "Warning: login will replace the entire default TCCLI credential file, including any existing keys or SSO settings. Continue? [y/N]: ")
			line, readErr := reader.ReadSlice('\n')
			answer := strings.ToLower(strings.TrimSpace(string(line)))
			if readErr != nil || (answer != "y" && answer != "yes") {
				return fail(1, errors.New("login canceled; existing TCCLI credentials were not changed"))
			}
			stdin = reader
			overwriteCredentials = true
		}
	}

	var child *exec.Cmd
	if len(command) > 0 {
		child = exec.CommandContext(ctx, command[0], command[1:]...)
		if child.Err != nil {
			return fail(1, fmt.Errorf("find child command: %w", child.Err))
		}
	}
	inBrowser := settings.IDPURL != "" && !explicit["saml-file"]
	var assertion string
	var err error
	if inBrowser {
		assertion, err = browser(ctx, settings.IDPURL, *browserChoice, *browserDiagnostics, stderr)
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
		if jsonOutput {
			if err := json.NewEncoder(stdout).Encode(creds); err != nil {
				return fail(1, errors.New("could not write credential output"))
			}
			return 0
		}
		if err := saveTCCLICredentials(credentialPath, settings.Region, creds, overwriteCredentials); err != nil {
			return fail(1, fmt.Errorf("save TCCLI credentials: %w", err))
		}
		printCredentialSave(stdout, tccliProfile, credentialPath, creds.Expiration)
		if wslImport != nil {
			wslPath, err := transferToWSL(wslImport, settings.Region, creds)
			if err != nil {
				return fail(1, fmt.Errorf("Windows credentials were saved, but WSL sync failed: %w", err))
			}
			if wslDistro == "" {
				fmt.Fprintf(stdout, "Saved temporary credentials to TCCLI profile %q in the default WSL distribution.\n", tccliProfile)
			} else {
				fmt.Fprintf(stdout, "Saved temporary credentials to TCCLI profile %q in WSL distribution %q.\n", tccliProfile, wslDistro)
			}
			fmt.Fprintln(stdout, "WSL credential file:", wslPath)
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
