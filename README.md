# saml2tencentcloud

Exchange a Tencent Cloud SAML 2.0 response for temporary STS credentials without a permanent Tencent Cloud access key. Inspired by [saml2aws](https://github.com/Versent/saml2aws), this CLI supports `configure` for saving named profiles, `login` for retrieving temporary credentials, and `exec` for running a command with those credentials. Use browser sign-in with CAM role selection, or supply a SAML response yourself. Credentials do not refresh automatically.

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

Profile names use lowercase ASCII letters, digits, hyphens, or underscores and must start with a letter or digit. Profiles are JSON files in the OS user configuration directory under `saml2tencentcloud/profiles/` (for example, `%APPDATA%\saml2tencentcloud\profiles` on Windows or `~/.config/saml2tencentcloud/profiles/` by default on Linux). The CLI does not save passwords, SAML responses, or STS credentials. Do not put credentials in the IdP URL.

`login` and `exec` use the saved `default` profile automatically if it exists. Use `--profile NAME` to select another, settings flags to override values, or `--no-profile` to ignore saved settings.

## Browser sign-in and role selection

On Windows or Linux, install Microsoft Edge, Google Chrome, or Chromium and use the CLI from a graphical session. The CLI starts an isolated temporary browser profile; no browser driver download or IdP-specific plugin is needed. Complete sign-in and MFA in the browser. The CLI reads the standard SAML form handoff to Tencent Cloud's China or international sign-in endpoint in the sign-in tab and keeps the response in memory for the STS exchange.

If browser startup fails, the CLI names the browser it selected and reports a reason without printing raw browser logs. Check whether that browser opens normally and whether your organization permits local browser automation. If it is unavailable or disallowed, use the file/stdin fallback.

If the IdP returns one CAM role, the CLI selects it. If several roles match, choose by number in the terminal, or pass `--role-arn` and, if needed, `--principal-arn` to select without a role prompt. The browser sign-in itself is still interactive. If the IdP's browser flow is unsupported or your organization requires a managed browser profile, use its approved file/stdin workflow instead.

## Run a command with temporary credentials

If `tccli` is not configured, first set its non-secret defaults; permanent keys are not needed:

```powershell
tccli configure set region ap-guangzhou output json
```

```powershell
saml2tencentcloud exec --profile work -- tccli cvm DescribeInstances --region ap-guangzhou
```

`exec` sets `TENCENTCLOUD_SECRET_ID`, `TENCENTCLOUD_SECRET_KEY`, and `TENCENTCLOUD_TOKEN` in the child process, not in the parent shell. It returns the child's exit code. For `tccli`, omit `--profile` and explicit credential options so it uses the injected environment credentials. Choose a command permitted by your CAM role, and only run commands you trust with those credentials.

## Get credentials as JSON

`login` writes `secretId`, `secretKey`, `token`, `expiration` (UTC), and `expiredTime` (Unix seconds) to stdout. Only use it when the consumer can handle secrets securely. Do not copy its output into logs or commit it.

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