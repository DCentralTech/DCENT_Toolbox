[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $SecureBootKey,

    [Parameter(Mandatory = $true)]
    [string] $SecureBootCertificate,

    [Parameter(Mandatory = $true)]
    [string] $PcrKey,

    [Parameter(Mandatory = $true)]
    [string] $PcrCertificate,

    [Parameter(Mandatory = $true)]
    [string] $OutputDirectory,

    [switch] $Development,
    [switch] $KeepBuildVolume
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$imageRoot = (Resolve-Path -LiteralPath $PSScriptRoot).Path
$toolboxRoot = (Resolve-Path -LiteralPath (Join-Path $imageRoot "..\..")).Path
$toolchainImage = "dcent/nano3-authority-mkosi:v26"
$toolsVolume = "dcent-nano3-authority-mkosi-tools"
$toolsRoot = "/var/lib/dcent/nano3-authority-mkosi-tools"
$toolsTree = "$toolsRoot/tree-systemd260"
$buildVolume = "dcent-nano3-authority-build-$([Guid]::NewGuid().ToString('N').ToLowerInvariant())"
$archivePath = $null
$buildVolumeCreated = $false

function Resolve-RegularFile {
    param([string] $Path, [string] $Description)

    $resolved = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).Path
    $item = Get-Item -LiteralPath $resolved -Force
    if (-not $item.PSIsContainer -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        return $resolved
    }
    throw "$Description must be a real regular file: $Path"
}

function Invoke-Docker {
    param([string[]] $DockerArguments)

    & docker @DockerArguments
    if ($LASTEXITCODE -ne 0) {
        throw "docker command failed with exit code $LASTEXITCODE"
    }
}

function Invoke-Git {
    param([string[]] $GitArguments)

    & git -C $toolboxRoot @GitArguments
    if ($LASTEXITCODE -ne 0) {
        throw "git command failed with exit code $LASTEXITCODE"
    }
}

function Test-PathInside {
    param([string] $Candidate, [string] $Parent)

    $parentPrefix = $Parent.TrimEnd('\') + '\'
    return $Candidate.StartsWith($parentPrefix, [StringComparison]::OrdinalIgnoreCase)
}

$secureBootKeyPath = Resolve-RegularFile $SecureBootKey "Secure Boot key"
$secureBootCertificatePath = Resolve-RegularFile $SecureBootCertificate "Secure Boot certificate"
$pcrKeyPath = Resolve-RegularFile $PcrKey "PCR key"
$pcrCertificatePath = Resolve-RegularFile $PcrCertificate "PCR certificate"
$outputPath = [IO.Path]::GetFullPath($OutputDirectory)

if ($secureBootKeyPath -eq $pcrKeyPath) {
    throw "Secure Boot and PCR signing keys must be distinct files"
}
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $secureBootKeyPath).Hash -eq
    (Get-FileHash -Algorithm SHA256 -LiteralPath $pcrKeyPath).Hash) {
    throw "Secure Boot and PCR signing keys contain the same private key bytes"
}
if (Test-Path -LiteralPath $outputPath) {
    $outputItem = Get-Item -LiteralPath $outputPath -Force
    if (-not $outputItem.PSIsContainer) {
        throw "Output path is not a directory: $outputPath"
    }
    if (Get-ChildItem -LiteralPath $outputPath -Force | Select-Object -First 1) {
        throw "Output directory must be empty: $outputPath"
    }
}
if ($outputPath -eq $toolboxRoot -or $outputPath -eq $imageRoot) {
    throw "Output directory must not be a source directory"
}

& docker version --format '{{.Server.Version}}' | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Docker is unavailable"
}

$sourceCommit = (& git -C $toolboxRoot rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $sourceCommit -notmatch '^[0-9a-f]{40}$') {
    throw "Cannot resolve the toolbox source commit"
}

if (-not $Development) {
    $packagingStatus = & git -C $toolboxRoot status --porcelain --untracked-files=all -- packaging/nano3-authority-image
    if ($LASTEXITCODE -ne 0 -or $packagingStatus) {
        throw "Production builds require the authority-image packaging tree to be committed and clean"
    }
    foreach ($keyPath in @($secureBootKeyPath, $secureBootCertificatePath, $pcrKeyPath, $pcrCertificatePath)) {
        if (Test-PathInside $keyPath $toolboxRoot) {
            throw "Production signing material must be outside the source repository: $keyPath"
        }
    }
}

try {
    Invoke-Docker @(
        "build",
        "--pull=false",
        "--provenance=false",
        "--tag", $toolchainImage,
        (Join-Path $imageRoot "toolchain")
    )
    $toolchainImageId = (& docker image inspect $toolchainImage --format '{{.Id}}').Trim()
    if ($LASTEXITCODE -ne 0 -or $toolchainImageId -notmatch '^sha256:[0-9a-f]{64}$') {
        throw "Cannot resolve the pinned toolchain image ID"
    }

    if (-not $Development) {
        foreach ($certificatePath in @($secureBootCertificatePath, $pcrCertificatePath)) {
            $certificateMount = "type=bind,source=$certificatePath,target=/certificate,readonly"
            $subject = & docker run --rm --mount $certificateMount --entrypoint /usr/bin/openssl $toolchainImage x509 -in /certificate -noout -subject
            if ($LASTEXITCODE -ne 0) {
                throw "Certificate validation failed: $certificatePath"
            }
            if ($subject -match '(?i)\b(dev|test|development)\b') {
                throw "Production certificate subject is marked for development or testing: $subject"
            }
            & docker run --rm --mount $certificateMount --entrypoint /usr/bin/openssl $toolchainImage x509 -in /certificate -checkend 15552000 -noout
            if ($LASTEXITCODE -ne 0) {
                throw "Production certificate expires in less than 180 days: $certificatePath"
            }
        }
    }

    Invoke-Docker @("volume", "create", $buildVolume)
    $buildVolumeCreated = $true

    if ($Development) {
        $imageMount = "type=bind,source=$imageRoot,target=/host/image,readonly"
        $sourceMount = "type=bind,source=$(Join-Path $toolboxRoot 'src\dcent_toolbox'),target=/host/dcent_toolbox,readonly"
        $stageScript = @'
set -eu
install -d -m 0755 /work/packaging/nano3-authority-image /work/src/dcent_toolbox
for item in README.md build-image.ps1 emit-build-metadata.sh emit-image-identity.sh finalize-output.sh mkosi.build mkosi.conf mkosi.finalize mkosi.postinst mkosi.postoutput qemu-smoke-test.sh verify-image.sh mkosi.extra mkosi.repart toolchain tools-tree; do
    cp -R "/host/image/$item" /work/packaging/nano3-authority-image/
done
cp -R /host/dcent_toolbox/. /work/src/dcent_toolbox/
find /work -type d -exec chmod 0755 '{}' +
find /work -type f -exec chmod 0644 '{}' +
chmod 0755 /work/packaging/nano3-authority-image/*.sh
chmod 0755 /work/packaging/nano3-authority-image/mkosi.build
chmod 0755 /work/packaging/nano3-authority-image/mkosi.finalize
chmod 0755 /work/packaging/nano3-authority-image/mkosi.postinst
chmod 0755 /work/packaging/nano3-authority-image/mkosi.postoutput
'@
        $stageScript = $stageScript.Replace("`r", "")
        Invoke-Docker @(
            "run", "--rm",
            "--mount", "type=volume,source=$buildVolume,target=/work",
            "--mount", $imageMount,
            "--mount", $sourceMount,
            "--entrypoint", "/bin/sh",
            $toolchainImage,
            "-c", $stageScript
        )
        $sourceMode = "working-tree"
    }
    else {
        $archivePath = Join-Path ([IO.Path]::GetTempPath()) "dcent-nano3-authority-$([Guid]::NewGuid().ToString('N')).tar"
        Invoke-Git @(
            "archive", "--format=tar", "--output=$archivePath", "HEAD",
            "packaging/nano3-authority-image", "src/dcent_toolbox"
        )
        $archiveMount = "type=bind,source=$archivePath,target=/source.tar,readonly"
        Invoke-Docker @(
            "run", "--rm",
            "--mount", "type=volume,source=$buildVolume,target=/work",
            "--mount", $archiveMount,
            "--entrypoint", "/bin/sh",
            $toolchainImage,
            "-c", "set -eu; tar -xf /source.tar -C /work"
        )
        $sourceMode = "commit"
    }

    $toolsProbe = 'set -eu; tree=/tools/tree-systemd260; test -e $tree/etc/resolv.conf || test -L $tree/etc/resolv.conf; test -x $tree/usr/bin/systemd-repart; test -x $tree/usr/lib/systemd/systemd-measure; test -x $tree/usr/lib/systemd/systemd-sbsign; test -x $tree/usr/lib/systemd/systemd-keyutil; chroot $tree /usr/lib/systemd/systemd-measure --version | grep -q ^systemd.260; chroot $tree /usr/lib/systemd/systemd-measure --help | grep -q policy-digest'
    & docker run --rm --mount "type=volume,source=$toolsVolume,target=/tools" --entrypoint /bin/sh $toolchainImage -c $toolsProbe
    if ($LASTEXITCODE -ne 0) {
        Invoke-Docker @(
            "run", "--privileged", "--rm",
            "--mount", "type=volume,source=$buildVolume,target=/work",
            "--mount", "type=volume,source=$toolsVolume,target=$toolsRoot",
            "--workdir", "/work/packaging/nano3-authority-image/tools-tree",
            $toolchainImage,
            "--force", "build"
        )
    }

    $incremental = if ($Development) { "yes" } else { "no" }
    Invoke-Docker @(
        "run", "--privileged", "--rm",
        "--mount", "type=volume,source=$buildVolume,target=/work",
        "--mount", "type=volume,source=$toolsVolume,target=$toolsRoot",
        "--mount", "type=bind,source=$secureBootKeyPath,target=/keys/secureboot.key,readonly",
        "--mount", "type=bind,source=$secureBootCertificatePath,target=/keys/secureboot.crt,readonly",
        "--mount", "type=bind,source=$pcrKeyPath,target=/keys/pcr.key,readonly",
        "--mount", "type=bind,source=$pcrCertificatePath,target=/keys/pcr.crt,readonly",
        "--workdir", "/work/packaging/nano3-authority-image",
        $toolchainImage,
        "--workspace-directory=$toolsRoot/workspace",
        "--package-cache-dir=$toolsRoot/pkgcache",
        "--cache-directory=$toolsRoot/cache",
        "--incremental=$incremental",
        "--force",
        "--secure-boot-key=/keys/secureboot.key",
        "--secure-boot-certificate=/keys/secureboot.crt",
        "--sign-expected-pcr-key=/keys/pcr.key",
        "--sign-expected-pcr-certificate=/keys/pcr.crt",
        "build"
    )

    $developmentValue = if ($Development) { "true" } else { "false" }
    Invoke-Docker @(
        "run", "--rm",
        "--mount", "type=volume,source=$buildVolume,target=/work",
        "--mount", "type=bind,source=$secureBootCertificatePath,target=/keys/secureboot.crt,readonly",
        "--mount", "type=bind,source=$pcrCertificatePath,target=/keys/pcr.crt,readonly",
        "--entrypoint", "/bin/sh",
        $toolchainImage,
        "/work/packaging/nano3-authority-image/emit-build-metadata.sh",
        "/work/packaging/nano3-authority-image/mkosi.output",
        "/work", $sourceCommit, $sourceMode, $toolchainImageId,
        "/keys/secureboot.crt", "/keys/pcr.crt", $developmentValue,
        "dcent-nano3-authority_0.1.0.build.json"
    )
    Invoke-Docker @(
        "run", "--rm",
        "--mount", "type=volume,source=$buildVolume,target=/work",
        "--entrypoint", "/bin/sh",
        $toolchainImage,
        "/work/packaging/nano3-authority-image/emit-image-identity.sh",
        "/work/packaging/nano3-authority-image/mkosi.output",
        "/work/packaging/nano3-authority-image/mkosi.output/dcent-nano3-authority_0.1.0.identity.json"
    )
    Invoke-Docker @(
        "run", "--rm",
        "--mount", "type=volume,source=$buildVolume,target=/work",
        "--entrypoint", "/bin/sh",
        $toolchainImage,
        "/work/packaging/nano3-authority-image/finalize-output.sh",
        "/work/packaging/nano3-authority-image/mkosi.output"
    )
    Invoke-Docker @(
        "run", "--rm",
        "--mount", "type=volume,source=$buildVolume,target=/work",
        "--mount", "type=volume,source=$toolsVolume,target=/tools",
        "--mount", "type=bind,source=$secureBootCertificatePath,target=/keys/secureboot.crt,readonly",
        "--mount", "type=bind,source=$pcrCertificatePath,target=/keys/pcr.crt,readonly",
        "--entrypoint", "/bin/sh",
        $toolchainImage,
        "/work/packaging/nano3-authority-image/verify-image.sh",
        "/work/packaging/nano3-authority-image/mkosi.output",
        "/keys/secureboot.crt", "/keys/pcr.crt", "/tools/tree-systemd260"
    )
    Invoke-Docker @(
        "run", "--rm",
        "--mount", "type=volume,source=$buildVolume,target=/work",
        "--mount", "type=bind,source=$secureBootCertificatePath,target=/keys/secureboot.crt,readonly",
        "--entrypoint", "/bin/sh",
        $toolchainImage,
        "/work/packaging/nano3-authority-image/qemu-smoke-test.sh",
        "/work/packaging/nano3-authority-image/mkosi.output",
        "/keys/secureboot.crt"
    )

    if (-not (Test-Path -LiteralPath $outputPath)) {
        New-Item -ItemType Directory -Path $outputPath | Out-Null
    }
    Invoke-Docker @(
        "run", "--rm",
        "--mount", "type=volume,source=$buildVolume,target=/work",
        "--mount", "type=bind,source=$outputPath,target=/export",
        "--entrypoint", "/bin/sh",
        $toolchainImage,
        "-c", "set -eu; cp -a /work/packaging/nano3-authority-image/mkosi.output/. /export/"
    )
    Invoke-Docker @(
        "run", "--rm",
        "--mount", "type=bind,source=$outputPath,target=/export,readonly",
        "--workdir", "/export",
        "--entrypoint", "/usr/bin/sha256sum",
        $toolchainImage,
        "--check", "--strict", "SHA256SUMS"
    )
    Write-Host "Verified authority image exported to $outputPath"
}
finally {
    if ($archivePath -and (Test-Path -LiteralPath $archivePath)) {
        Remove-Item -LiteralPath $archivePath -Force
    }
    if ($buildVolumeCreated -and -not $KeepBuildVolume) {
        if ($buildVolume -notmatch '^dcent-nano3-authority-build-[0-9a-f]{32}$') {
            throw "Refusing to remove an unexpected Docker volume name: $buildVolume"
        }
        & docker volume rm $buildVolume | Out-Null
    }
}
