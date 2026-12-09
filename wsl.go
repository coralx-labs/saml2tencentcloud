package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"unicode"
)

const importDestinationRefused = 3

// This script runs as the distro's default user. Only the profile name is an argument.
const wslCredentialWriter = `set -eu
umask 077
case "${HOME:-}" in /*) ;; *) exit 1 ;; esac
dir="$HOME/.tccli"
[ ! -L "$dir" ] || exit 1
mkdir -p -- "$dir"
credential="$dir/$1.credential"
config="$dir/$1.configure"
tmp=''
conf_tmp=''
trap '[ -z "$tmp" ] || rm -f -- "$tmp"; [ -z "$conf_tmp" ] || rm -f -- "$conf_tmp"' EXIT
trap 'exit 1' HUP INT TERM
check_destination() {
    replace=0
    if [ -L "$credential" ]; then exit 3; fi
    if [ -e "$credential" ]; then
        [ -f "$credential" ] && grep -Fxq '  "managedBy": "saml2tencentcloud"' "$credential" || exit 3
        replace=1
    fi
}
check_destination
IFS= read -r config_data
tmp=$(mktemp "$dir/.saml2tencentcloud-XXXXXX")
cat > "$tmp"
[ -s "$tmp" ] || exit 1
if [ ! -e "$config" ] && [ ! -L "$config" ]; then
    conf_tmp=$(mktemp "$dir/.saml2tencentcloud-config-XXXXXX")
    printf '%s\n' "$config_data" > "$conf_tmp"
    ln -T -- "$conf_tmp" "$config" || [ -f "$config" ] || exit 1
fi
check_destination
if [ "$replace" -eq 1 ]; then
    mv -fT -- "$tmp" "$credential"
else
    ln -T -- "$tmp" "$credential" || { [ ! -e "$credential" ] && [ ! -L "$credential" ] && exit 1; exit 3; }
fi
printf '%s\n' "$credential"
`

type credentialTransfer struct {
	Region      string      `json:"region"`
	Credentials credentials `json:"credentials"`
}

// Go's flag package requires string values. Normalize a bare --wsl without touching other flags' values.
func normalizeLoginFlags(args []string, flags *flag.FlagSet) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" || !strings.HasPrefix(arg, "-") || arg == "-" {
			return append(out, args[i:]...)
		}
		name, _, hasValue := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-"), "=")
		if name == "wsl" && !hasValue {
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				out = append(out, "--wsl="+args[i+1])
				i++
			} else {
				out = append(out, "--wsl=")
			}
			continue
		}
		out = append(out, arg)
		if f := flags.Lookup(name); f != nil && !hasValue && i+1 < len(args) {
			boolean, ok := f.Value.(interface{ IsBoolFlag() bool })
			if !ok || !boolean.IsBoolFlag() {
				i++
				out = append(out, args[i])
			}
		}
	}
	return out
}

func wslImportArgs(distro, profile string) ([]string, error) {
	if distro != "" && (strings.TrimSpace(distro) != distro || strings.HasPrefix(distro, "-") || strings.ContainsFunc(distro, unicode.IsControl)) {
		return nil, errors.New("invalid WSL distribution name")
	}
	if err := validateProfileName(profile); err != nil {
		return nil, err
	}
	var args []string
	if distro != "" {
		args = append(args, "--distribution", distro)
	}
	return append(args, "--exec", "/bin/sh", "-c", wslCredentialWriter, "saml2tencentcloud-wsl", profile), nil
}

func prepareWSLImport(ctx context.Context, distro, profile string) (*exec.Cmd, error) {
	if runtime.GOOS != "windows" {
		return nil, errors.New("--wsl must be used from the Windows CLI")
	}
	args, err := wslImportArgs(distro, profile)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, "wsl.exe", args...)
	if cmd.Err != nil {
		return nil, errors.New("could not find wsl.exe; install or enable WSL first")
	}
	return cmd, nil
}

func transferToWSL(cmd *exec.Cmd, region string, creds credentials) (string, error) {
	if creds.ExpiredTime <= time.Now().Unix() {
		return "", errors.New("temporary credentials expired before WSL sync")
	}
	var input bytes.Buffer
	if err := encodeTCCLIConfig(&input, region); err != nil {
		return "", errors.New("could not prepare TCCLI configuration for WSL")
	}
	if err := encodeTCCLICredentials(&input, creds); err != nil {
		return "", errors.New("could not prepare temporary credentials for WSL")
	}
	cmd.Stdin = &input
	output, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == importDestinationRefused {
			return "", errors.New("WSL profile already holds credentials not managed by this tool; choose another --tccli-profile")
		}
		return "", errors.New("could not save credentials in WSL; check that the distribution can run /bin/sh and write to its user's ~/.tccli directory")
	}
	path := strings.TrimSuffix(strings.TrimSuffix(string(output), "\n"), "\r")
	if !strings.HasPrefix(path, "/") || !strings.HasSuffix(path, ".credential") || strings.ContainsFunc(path, unicode.IsControl) {
		return "", errors.New("WSL did not report a valid credential file path")
	}
	return path, nil
}

func importCredentials(args []string, stdin io.Reader, stdout io.Writer) (int, error) {
	flags := commandFlags("import-credentials")
	profile := flags.String("tccli-profile", defaultProfileName, "TCCLI profile to write")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, "Usage: saml2tencentcloud import-credentials [--tccli-profile NAME]\nReads a temporary credential transfer from stdin without printing the credentials.")
		return 0, nil
	} else if err != nil || flags.NArg() != 0 {
		return 2, errors.New("invalid import flags; see import-credentials --help")
	}
	path, err := tccliCredentialPath(*profile)
	if err != nil {
		return 2, err
	}
	const maxTransfer = 64 << 10
	data, err := io.ReadAll(io.LimitReader(stdin, maxTransfer+1))
	if err != nil || len(data) > maxTransfer {
		return 1, errors.New("could not read temporary credential transfer")
	}
	var transfer credentialTransfer
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&transfer) != nil || decoder.Decode(new(any)) != io.EOF {
		return 1, errors.New("invalid temporary credential transfer")
	}
	creds := transfer.Credentials
	if strings.TrimSpace(transfer.Region) == "" || strings.TrimSpace(creds.SecretID) == "" || strings.TrimSpace(creds.SecretKey) == "" || strings.TrimSpace(creds.Token) == "" {
		return 1, errors.New("temporary credential transfer is missing required fields")
	}
	if creds.ExpiredTime <= time.Now().Unix() || creds.Expiration.IsZero() || creds.Expiration.Unix() != creds.ExpiredTime {
		return 1, errors.New("temporary credentials are expired or have an invalid expiration")
	}
	if err := saveTCCLICredentials(path, transfer.Region, creds, false); err != nil {
		if errors.Is(err, errUnmanagedCredentials) {
			return importDestinationRefused, err
		}
		return 1, fmt.Errorf("save imported TCCLI credentials: %w", err)
	}
	printCredentialSave(stdout, *profile, path, creds.Expiration)
	return 0, nil
}
