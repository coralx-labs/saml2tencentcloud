# saml2tencentcloud — Tencent Cloud SAML SSO CLI

Sign in to Tencent Cloud through Microsoft Entra ID or another compatible SAML 2.0 identity provider and get temporary STS credentials for TCCLI and Terraform. The CLI runs on Windows and Linux. In WSL, it opens Windows Edge for sign-in and MFA without requiring a browser inside WSL.

**[Download for Windows or Linux](https://github.com/coralx-labs/saml2tencentcloud/releases)**

腾讯云 SAML 单点登录命令行工具，为 TCCLI 和 Terraform 获取 STS 临时凭证，支持 Windows、Linux 和 WSL。

Inspired by [saml2aws](https://github.com/Versent/saml2aws), the CLI supports `configure` for saving named profiles, `login` for saving temporary credentials, and `exec` for running a command with those credentials. Use browser sign-in with CAM role selection, or supply a SAML response yourself. Credentials do not refresh automatically.

This is an independent project and is not affiliated with or endorsed by Tencent Cloud. It calls Tencent Cloud's public STS API directly without bundling the Tencent Cloud SDK. Use it only with accounts and roles you are authorized to access.

## Install

Download the Windows x64 or Linux x64 ZIP from [GitHub Releases](https://github.com/coralx-labs/saml2tencentcloud/releases). Extract the archive and run the executable. On Linux, restore execute permission with `chmod +x saml2tencentcloud` after extracting.

For a development build, open **Actions → Build CLI**, select a successful run, and download the Windows or Linux ZIP under **Artifacts**. CI artifacts expire after 7 days.

To build from source, run this from the repository root using Go 1.23 or later:

```powershell
go install .
```

Ensure the Go binary directory (`go env GOBIN`, or `bin` under `go env GOPATH` if `GOBIN` is unset) is on `PATH`.

Check the installed CLI version:

```powershell
saml2tencentcloud version
```

`--version` also works. Tagged CI builds report the release tag; local builds without version metadata report `dev`.

## Prerequisites

Ask your CAM administrator for the HTTPS URL of your organization's **Tencent Cloud SAML app**, an STS region, and access to the CAM roles you need. Use the app that your organization approves for this workflow. If you use file/stdin instead of browser sign-in, also ask for the role ARN and the ARN of its trusted SAML provider. [Tencent Cloud STS](https://cloud.tencent.com/document/api/1312/48196) validates the assertion and role trust.

## Save a profile

Run `configure` to enter the IdP app URL, STS region, and optional session and role settings:

```powershell
saml2tencentcloud configure --profile work
```

For browser sign-in, leave the role and SAML provider ARNs blank to discover them from the SAML response. To configure the same profile without prompts, use flags:

```powershell
saml2tencentcloud configure --profile work `
    --idp-url 'https://idp.example.org/apps/tencent-cloud' `
    --region 'ap-guangzhou'
saml2tencentcloud login --profile work
```

Omit `--profile` to configure the `default` profile. To update a profile, run `configure` again and press Enter to keep existing values, or supply only the settings flags you want to change. To clear previously pinned role filters, pass `--role-arn= --principal-arn=` with the browser URL configured.

Profile names use lowercase ASCII letters, digits, hyphens, or underscores and must start with a letter or digit.

### Where profiles are saved

| OS | Path for profile `work` |
| --- | --- |
| Windows | `%APPDATA%\saml2tencentcloud\profiles\profile-work.json` |
| Linux | `$XDG_CONFIG_HOME/saml2tencentcloud/profiles/profile-work.json`, or `~/.config/saml2tencentcloud/profiles/profile-work.json` if `XDG_CONFIG_HOME` is unset |

On Windows, run `explorer "$env:APPDATA\saml2tencentcloud\profiles"` in PowerShell to open the folder after saving a profile. If you omitted `--profile`, look for `profile-default.json`.

These files contain sign-in settings only, not passwords, SAML responses, or STS credentials. Do not put credentials in the IdP URL. `login` saves temporary credentials separately to the TCCLI credential file under `~/.tccli/`.

`login` and `exec` use the saved `default` profile automatically if it exists. Use `--profile NAME` to select another, settings flags to override values, or `--no-profile` to ignore saved settings.

## List or view profiles

```powershell
saml2tencentcloud profiles list
saml2tencentcloud profiles show work
```

`profiles show` without a name displays `default`. Its JSON output includes `configPath`, the absolute path to the saved SAML configuration file, not the TCCLI credential file. It omits the IdP URL's user info, query, and fragment. The local path, URL host and path, and CAM identifiers can still reveal internal details; avoid posting the output publicly.

## Browser sign-in and role selection

On Windows or Linux, install Microsoft Edge, Google Chrome, or Chromium and use the CLI from a graphical session. The CLI starts an isolated temporary browser profile; no browser driver download or IdP-specific plugin is needed. Complete sign-in and MFA in the browser. The CLI reads the standard SAML form handoff to Tencent Cloud's China or international sign-in endpoint in the sign-in tab and keeps the response in memory for the STS exchange.

The native Windows CLI launches Edge directly without requiring Windows PowerShell 5.1. It waits for the isolated browser to be ready even if the Edge launcher has already exited successfully. It passes an empty `__COMPAT_LAYER` to Edge when the value is unset, empty, or `RunAsInvoker`, leaving the shell environment unchanged. On startup failure, `--browser-diagnostics` reports Edge's exit code if the launcher has exited.

If browser startup fails, the CLI names the browser it selected and reports a reason without printing raw browser logs. If your organization permits local browser automation, try another installed browser with `saml2tencentcloud login --profile work --browser chrome`. Both `login` and `exec` default to `windows-edge` inside WSL and `edge` elsewhere. Use `--browser` to select `edge`, `chrome`, `chromium`, `windows-edge` (WSL only), or `auto` to discover an installed native browser. This does not change your system's default browser. If browser automation is unavailable or disallowed, use the file/stdin fallback.

If the IdP returns one CAM role, the CLI selects it. If several roles match, choose by number in the terminal, or pass `--role-arn` and, if needed, `--principal-arn` to select without a role prompt. The browser sign-in itself is still interactive. If the IdP's browser flow is unsupported or your organization requires a managed browser profile, use its approved file/stdin workflow instead.

### Diagnose a missing SAML handoff

If Edge reaches the Tencent Cloud console but the CLI is still waiting, retry with:

```powershell
saml2tencentcloud login --profile work --browser-diagnostics
```

The diagnostic output goes to stderr. It reports the host and path of Tencent Cloud document POSTs in the original tab, when a new tab is being watched, and when that tab submits to a supported SAML endpoint. It does not print query strings, cookies, headers, or form bodies. Matching a supported endpoint does not prove that the POST contained a valid SAML response. Review paths for internal identifiers before sharing any output.

### Sign in to Tencent Cloud with Microsoft Entra ID

Use the user access URL for your organization's **Tencent Cloud SAML enterprise application** as `--idp-url`, not an Entra administration or federation metadata URL. Ask your administrator to assign your account to the application and configure the Tencent Cloud reply URL and CAM role claim as described in [Tencent Cloud's Entra setup guide](https://cloud.tencent.com/document/product/598/35713).

When Entra shows an account picker after redirecting, select the assigned work account or choose **Use another account** in the browser, then complete MFA if prompted. The CLI watches both the original tab and new tabs opened in its isolated browser for the supported Tencent Cloud SAML handoff. If the response contains multiple CAM roles, select one afterward in the terminal. A browser account picker and the CLI's CAM role picker are separate. If the flow uses a different SAML endpoint, opens an external browser session, or requires a managed browser profile, use the approved file/stdin fallback.

## Run a command with temporary credentials

If `tccli` is not configured, first set its non-secret defaults; permanent keys are not needed:

```powershell
tccli configure set region ap-guangzhou output json
```

```powershell
saml2tencentcloud exec --profile work -- tccli cvm DescribeInstances --region ap-guangzhou
```

`exec` sets `TENCENTCLOUD_SECRET_ID`, `TENCENTCLOUD_SECRET_KEY`, and `TENCENTCLOUD_TOKEN` in the child process, not in the parent shell. It returns the child's exit code. For `tccli`, omit `--profile` and explicit credential options so it uses the injected environment credentials. Choose a command permitted by your CAM role, and only run commands you trust with those credentials.

## Use Tencent Cloud SAML credentials with TCCLI and Terraform

`login` saves temporary credentials to `~/.tccli/default.credential` (`%USERPROFILE%\.tccli\default.credential` on Windows) and displays the profile, expiry, and credential file path without printing the credentials. It creates a companion `.configure` file if missing and leaves any existing configuration untouched. Rerun login to renew the credentials; they are not refreshed automatically. Keep the credential file private and out of source control.

Use `--tccli-profile NAME` to write a different destination, independent of the SAML `--profile`. Login refreshes credential files managed by this CLI without prompting. If you omit `--tccli-profile` and the default credential file was created by another tool, interactive login warns you and asks before replacing it. Press Enter or answer `n` to leave it untouched. For an explicitly selected destination or when stdin is redirected, replacing an unmanaged file still requires `--overwrite-credentials`. Replacement discards the entire old credential file, including any keys or SSO settings.

TCCLI and the [TencentCloud Terraform provider](https://github.com/tencentcloudstack/terraform-provider-tencentcloud/blob/master/tencentcloud/provider.go) both support the default credential file. Terraform looks there when no `secret_id`, `secret_key`, or `security_token` is set in provider configuration or via `TENCENTCLOUD_SECRET_ID`, `TENCENTCLOUD_SECRET_KEY`, or `TENCENTCLOUD_SECURITY_TOKEN`. A provider `profile` or `shared_credentials_dir` setting (or its environment equivalent) changes where Terraform looks. For a named profile use `tccli --profile NAME` and Terraform's `profile` setting or `TENCENTCLOUD_PROFILE=NAME`. Other authentication sources such as assume-role settings can also change the effective identity.

For scripts that explicitly need the old JSON behavior, `login --json` sends credentials to stdout instead of writing a file. Use it only with a trusted consumer; the output contains secrets.

### Sign in from WSL using Windows Edge

From the Linux CLI in WSL, Windows Edge is selected automatically:

```bash
saml2tencentcloud login --profile work
```

You can also select it explicitly with `--browser windows-edge`. If Windows Edge or WSL interoperability is unavailable, the CLI reports the failure instead of silently switching browsers. Use an explicit native browser if WSL has a graphical session, or use `--saml-file` to skip the browser.

This mode requires WSL interoperability, Windows PowerShell, Windows Edge, and an interactive Windows desktop. It runs Edge in an isolated Windows profile and uses a loopback-only browser connection. Select your account and complete any MFA on the Windows desktop. The Linux CLI uses your WSL sign-in profile and saves credentials only to the WSL TCCLI profile. It does not need the Windows CLI, `--wsl`, or a SAML file.

### Save credentials in Windows and WSL

Only the Windows `saml2tencentcloud.exe` is needed. WSL must have `/bin/sh` and standard Linux utilities, as Ubuntu does. Run these commands from Windows PowerShell:

```powershell
wsl --list --verbose
saml2tencentcloud.exe login --profile work --wsl
# Or select a particular distribution:
saml2tencentcloud.exe login --profile work --wsl Ubuntu
```

A bare `--wsl` uses the default WSL distribution; an explicit value overrides it. Edge handles sign-in on Windows. The CLI writes the Windows TCCLI credential file, then sends only temporary STS credentials through `wsl.exe` stdin to the distro's default user, using the same `--tccli-profile` name in both environments. No SAML file or SSH setup is needed. The Windows and WSL TCCLI configurations are separate; an existing `.configure` file is left unchanged on either side.

Use this only with a trusted local distro. The WSL import refuses to replace an unmanaged credential file; use a different `--tccli-profile` if needed. On success, the CLI prints both the Windows credential file path and the path inside WSL. If WSL sync fails, the Windows credentials remain saved and the command exits nonzero. `--wsl` cannot be combined with `--json`.

### File/stdin fallback

Save the CAM role ARN, SAML provider ARN, and region in a profile without an IdP URL, or supply them as flags. Acquire a fresh Tencent Cloud SAML response through your organization's approved flow. Supply only raw XML or the base64 `SAMLResponse` value, not the entire HTML page or POST body.

```powershell
saml2tencentcloud login --profile work --saml-file 'C:\private\saml-response.txt'
```

A file overrides any configured browser URL. For a pipe, use `--saml-file -` explicitly when a URL is configured; profiles without a URL read stdin by default. If the role is not pinned and several roles match, specify `--role-arn` because the response pipe cannot also answer a role prompt. Use a file instead of a pipe if your child command needs stdin.

Use `--session-name` to override the session label and `--duration` to request a lifetime in seconds. Omitting `--duration` uses the STS default (7,200 seconds); STS documents a maximum request of 43,200 seconds, subject to applicable policy. Rerun the exchange with a fresh SAML response when credentials expire. Keep any assertion files out of the repository and delete them when done.

```powershell
saml2tencentcloud login --help
go test ./...
```

## Cut a release

After pushing the release commit to `main`, tag that commit with the next version and push the tag. For example:

```powershell
git tag -a v0.1.1 -m "Release v0.1.1"
git push origin v0.1.1
```

Once both builds pass, CI attaches the Windows and Linux ZIPs to a **draft** under [GitHub Releases](https://github.com/coralx-labs/saml2tencentcloud/releases). Review the generated notes and both ZIPs, choose whether to mark it as a pre-release, then publish manually. A rerun can replace the ZIPs on a draft but skips already published releases.

## License and security

This project's source code is licensed under the [MIT License](./LICENSE). Prebuilt archives include Go runtime and standard library notices under `third-party/go/` and linked dependency notices under `third-party/modules/`.

See the [security policy](./SECURITY.md) for private vulnerability reporting. Never post SAML assertions, STS credentials, or unredacted logs in public issues.