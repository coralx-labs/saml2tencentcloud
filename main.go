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
	"strings"
)

const usage = `Usage:
  saml2tencentcloud login [flags]
  saml2tencentcloud exec [flags] -- command [args...]

login writes temporary credentials as JSON to stdout.
exec passes temporary credentials to a child process without writing them to disk.
Use 'saml2tencentcloud login --help' to see the flags for both commands.`

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	client := newSTSClient(stsEndpoint)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr, client.assumeRole)
	cancel()
	os.Exit(code)
}

type exchangeFunc func(context.Context, string, assumeRoleRequest) (credentials, error)

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, exchange exchangeFunc) int {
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
	case "login", "exec":
	default:
		return fail(2, errors.New("expected login or exec; see --help"))
	}

	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.Usage = func() {}
	var input assumeRoleRequest
	flags.StringVar(&input.RoleARN, "role-arn", "", "Tencent Cloud CAM role ARN (required)")
	flags.StringVar(&input.PrincipalARN, "principal-arn", "", "Tencent Cloud CAM SAML provider ARN (required)")
	flags.StringVar(&input.SessionName, "session-name", "saml2tencentcloud", "STS role session name")
	flags.IntVar(&input.Duration, "duration", 0, "Requested lifetime in seconds (0 uses the STS default, max 43200)")
	region := flags.String("region", "", "Tencent Cloud STS region (required)")
	assertionFile := flags.String("saml-file", "-", "SAML response or assertion file (raw XML or base64); '-' reads stdin")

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
	for _, required := range []struct{ name, value string }{
		{"role-arn", input.RoleARN}, {"principal-arn", input.PrincipalARN},
		{"region", *region}, {"session-name", input.SessionName}, {"saml-file", *assertionFile},
	} {
		if strings.TrimSpace(required.value) == "" {
			return fail(2, fmt.Errorf("--%s must not be empty", required.name))
		}
	}
	if input.Duration < 0 || input.Duration > 43200 {
		return fail(2, errors.New("--duration must be between 0 and 43200 seconds"))
	}

	var child *exec.Cmd
	if len(command) > 0 {
		child = exec.CommandContext(ctx, command[0], command[1:]...)
		if child.Err != nil {
			return fail(1, fmt.Errorf("find child command: %w", child.Err))
		}
	}
	var err error
	input.Assertion, err = readAssertion(*assertionFile, stdin)
	if err != nil {
		return fail(1, err)
	}
	creds, err := exchange(ctx, *region, input)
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
