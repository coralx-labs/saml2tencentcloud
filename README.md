# saml2tencentcloud

Exchange a Tencent Cloud SAML 2.0 response for temporary STS credentials without a permanent Tencent Cloud access key. Inspired by [saml2aws](https://github.com/Versent/saml2aws), this CLI supports `login` for scripts and `exec` for running a command with temporary credentials. It does not automate browser sign-in, save profiles, or refresh credentials.

This is an independent project and is not affiliated with or endorsed by Tencent Cloud. It calls Tencent Cloud's public STS API directly without bundling the Tencent Cloud SDK. Use it only with accounts and roles you are authorized to access.

## Install

Download the Windows x64 or Linux x64 ZIP from [GitHub Releases](https://github.com/coralx-labs/saml2tencentcloud/releases). Extract the archive and run the executable. On Linux, restore execute permission with `chmod +x saml2tencentcloud` after extracting.

For a development build, open **Actions → Build CLI**, select a successful run, and download the Windows or Linux ZIP under **Artifacts**. CI artifacts expire after 7 days.

To build from source, run this from the repository root using Go 1.23 or later:

```powershell
go install .
```

Ensure the Go binary directory (`go env GOBIN`, or `bin` under `go env GOPATH` if `GOBIN` is unset) is on `PATH`.

## Prerequisites

Ask your Tencent Cloud CAM administrator for the role ARN, the ARN of its trusted SAML identity provider, and an STS region. Sign in through your organization's IdP using its approved workflow and obtain a fresh SAML response intended for Tencent Cloud. Supply either the raw XML or the base64 value of the `SAMLResponse` field (not the whole HTML page or URL-encoded POST body). The CLI reads stdin by default; `--saml-file` reads a file. The signed XML is forwarded unchanged to [Tencent Cloud STS](https://cloud.tencent.com/document/api/1312/48196), which validates the assertion and role trust.

## Run a command with temporary credentials

If `tccli` is not configured, first set its non-secret defaults; permanent keys are not needed:

```powershell
tccli configure set region ap-guangzhou output json
```

Replace the sample CAM ARNs, region, and file path with your own:

```powershell
$samlOptions = @(
    '--role-arn', 'qcs::cam::uin/123456789:roleName/ReadOnly',
    '--principal-arn', 'qcs::cam::uin/123456789:saml-provider/CorporateIdP',
    '--region', 'ap-guangzhou',
    '--saml-file', 'C:\private\saml-response.txt'
)
saml2tencentcloud exec @samlOptions -- tccli cvm DescribeInstances --region ap-guangzhou
```

`exec` sets `TENCENTCLOUD_SECRET_ID`, `TENCENTCLOUD_SECRET_KEY`, and `TENCENTCLOUD_TOKEN` in the child process, not in the parent shell. It returns the child's exit code. For `tccli`, omit `--profile` and explicit credential options so it uses the injected environment credentials. Choose a command permitted by your CAM role, and only run commands you trust with those credentials.

## Get credentials as JSON

```powershell
saml2tencentcloud login @samlOptions
```

`login` writes `secretId`, `secretKey`, `token`, `expiration` (UTC), and `expiredTime` (Unix seconds) to stdout. Only use it when the consumer can handle secrets securely. Do not copy its output into logs or commit it. For stdin, leave out `--saml-file` (or use `--saml-file -`) and pipe in only the SAML value. If your child command needs stdin, use `--saml-file` so that the assertion does not consume it.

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

This project's source code is licensed under the [MIT License](./LICENSE). Prebuilt archives also include notices for the bundled Go runtime and standard library under `third-party/go/`.

See the [security policy](./SECURITY.md) for private vulnerability reporting. Never post SAML assertions, STS credentials, or unredacted logs in public issues.