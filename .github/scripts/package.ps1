param(
    [Parameter(Mandatory)] [string] $OutputDirectory,
    [Parameter(Mandatory)] [ValidateSet('saml2tencentcloud', 'saml2tencentcloud.exe')] [string] $Binary,
    [ValidatePattern('^v[0-9][A-Za-z0-9.+-]*$')] [string] $Version
)

$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $OutputDirectory) {
    throw "The artifact staging directory already exists: $OutputDirectory"
}

$goRoot = go env GOROOT
if ($LASTEXITCODE -ne 0 -or -not $goRoot) { throw 'Could not locate GOROOT' }
$goRoot = [IO.Path]::GetFullPath($goRoot)
if (-not (Test-Path -LiteralPath (Join-Path $goRoot 'LICENSE') -PathType Leaf)) {
    throw 'The Go toolchain license is missing'
}

$packageDirs = go list -deps -f '{{if .Standard}}{{.Dir}}{{end}}' .
if ($LASTEXITCODE -ne 0) { throw 'Could not list Go standard library dependencies' }
$moduleDirs = go list -deps -f '{{if and .Module (not .Module.Main)}}{{.Module.Path}}|{{.Module.Dir}}{{end}}' .
if ($LASTEXITCODE -ne 0) { throw 'Could not list third-party Go dependencies' }

New-Item -ItemType Directory -Path $OutputDirectory | Out-Null
$executable = Join-Path $OutputDirectory $Binary
$buildArgs = @('build', '-trimpath', '-o', $executable)
if ($Version) {
    $buildArgs += @('-ldflags', "-X main.version=$Version")
}
go @buildArgs .
if ($LASTEXITCODE -ne 0) { throw 'Could not build the CLI' }
Copy-Item -LiteralPath 'LICENSE' -Destination $OutputDirectory

# Include notices at the toolchain root and in dependency package directories and their ancestors.
$toolchainNotices = Join-Path $OutputDirectory 'third-party/go'
$rootPrefix = $goRoot + [IO.Path]::DirectorySeparatorChar
$visited = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($path in @($goRoot) + $packageDirs) {
    if (-not $path) { continue }
    $dir = [IO.Path]::GetFullPath($path)
    while (($dir -eq $goRoot -or $dir.StartsWith($rootPrefix, [StringComparison]::Ordinal)) -and $visited.Add($dir)) {
        $relative = [IO.Path]::GetRelativePath($goRoot, $dir)
        $dest = Join-Path $toolchainNotices $relative
        $notices = Get-ChildItem -LiteralPath $dir -File | Where-Object {
            $_.Name -match '^(LICENSE|COPYING|NOTICE|PATENTS)([._-]|$)'
        }
        if ($notices) {
            New-Item -ItemType Directory -Path $dest -Force | Out-Null
            foreach ($notice in $notices) {
                Copy-Item -LiteralPath $notice.FullName -Destination $dest
            }
        }
        $dir = [IO.Path]::GetDirectoryName($dir)
    }
}
if (-not (Test-Path -LiteralPath (Join-Path $toolchainNotices 'LICENSE') -PathType Leaf)) {
    throw 'The Go toolchain license was not staged'
}

foreach ($entry in ($moduleDirs | Where-Object { $_ } | Sort-Object -Unique)) {
    $module, $dir = $entry -split '\|', 2
    $notices = @(Get-ChildItem -LiteralPath $dir -File | Where-Object {
        $_.Name -match '^(LICENSE|COPYING|NOTICE|PATENTS)([._-]|$)'
    })
    if (-not ($notices | Where-Object Name -Match '^(LICENSE|COPYING)([._-]|$)')) {
        throw "No license found for $module"
    }
    $dest = Join-Path $OutputDirectory "third-party/modules/$module"
    New-Item -ItemType Directory -Path $dest -Force | Out-Null
    foreach ($notice in $notices) {
        Copy-Item -LiteralPath $notice.FullName -Destination $dest
    }
}
