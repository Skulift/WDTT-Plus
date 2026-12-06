param(
    [Parameter(Mandatory)][string]$PayloadDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (-not $IsWindows) { throw 'Для сборки портативной версии нужны Windows и PowerShell 7.' }

. (Join-Path $PSScriptRoot '../scripts/artifact-output.ps1')
. (Join-Path $PSScriptRoot '../installer/package-version.ps1')
$payload = (Resolve-Path -LiteralPath $PayloadDirectory).Path
$out = [IO.Path]::GetFullPath($OutputDirectory)
$version = Get-TarvisPackageVersion
if ($out.StartsWith($payload + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase) -or
    $payload.StartsWith($out + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase) -or
    $out -eq $payload) { throw 'Каталог результата должен находиться вне файлов клиента.' }

$artifact = New-TarvisArtifactOutput $out 'portable-x64'
$temporaryRoot = (Resolve-Path -LiteralPath ([IO.Path]::GetTempPath())).Path
$work = Join-Path $temporaryRoot ('tarvis-portable-build-' + [guid]::NewGuid().ToString('N'))
try {
    $application = Join-Path $payload 'app'
    $service = Join-Path $payload 'service'
    $package = New-Item -ItemType Directory -Path (Join-Path $work 'package') -Force
    Get-ChildItem -LiteralPath $application -Force |
        Where-Object { $_.Extension -ne '.pdb' -and $_.Name -ne 'Tarvis.Service.exe' } |
        Copy-Item -Destination $package.FullName -Recurse
    foreach ($name in @('Tarvis.App.exe', 'Tarvis.App.pri', 'Tarvis.Service.dll', 'Tarvis.ico')) {
        if (-not (Test-Path -LiteralPath (Join-Path $package.FullName $name) -PathType Leaf)) {
            throw "В файлах Windows-сборки отсутствует $name."
        }
    }

    $transport = Join-Path $service 'tarvis-client.exe'
    $hashFile = Join-Path $service 'tarvis-client.exe.sha256'
    if ((Get-FileHash -LiteralPath $transport -Algorithm SHA256).Hash -ne (Get-Content -LiteralPath $hashFile -Raw).Trim()) {
        throw 'Хеш транспорта TARVIS не совпал.'
    }
    $wintun = Join-Path $service 'wintun.dll'
    $pin = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../../go_client/wintun-artifacts.json') -Raw | ConvertFrom-Json
    if ((Get-FileHash -LiteralPath $wintun -Algorithm SHA256).Hash -ne $pin.dll.amd64 -or
        (Get-AuthenticodeSignature -LiteralPath $wintun).Status -ne 'Valid') {
        throw 'Wintun не прошёл проверку.'
    }
    foreach ($file in @('tarvis-client.exe', 'tarvis-client.exe.sha256', 'wintun.dll', 'Wintun-LICENSE.txt',
                         'WireGuard-Windows-LICENSE.txt', 'Netipx-LICENSE.txt', 'WARP-MASQUE-NOTICES.txt')) {
        Copy-Item -LiteralPath (Join-Path $service $file) -Destination $package.FullName
    }

    $zip = Join-Path $work 'payload.zip'
    [IO.Compression.ZipFile]::CreateFromDirectory($package.FullName, $zip, [IO.Compression.CompressionLevel]::Optimal, $false)
    $hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    $publish = Join-Path $work 'publish'
    $project = Join-Path $PSScriptRoot 'Tarvis.Portable.csproj'
    $icon = Join-Path $package.FullName 'Tarvis.ico'
    Push-Location (Join-Path $PSScriptRoot '..')
    try {
        $publishArgs = @('publish', $project, '-c', 'Release', '-r', 'win-x64', '--self-contained', 'true',
            "-p:PortablePayload=$zip", "-p:PortablePayloadSha256=$hash", "-p:PortableIcon=$icon", '-o', $publish)
        & dotnet @publishArgs
        if ($LASTEXITCODE -ne 0) { throw 'Не удалось собрать портативный EXE.' }
    } finally { Pop-Location }

    $suffix = if ($version.Label) { '-' + $version.Label } else { '' }
    $installer = Join-Path $artifact.Stage "TARVIS-$($version.Version)-x64$suffix-portable.exe"
    $candidate = Join-Path $publish 'TARVIS.Portable.exe'
    $check = Start-Process -FilePath $candidate -ArgumentList '--verify-payload' -Wait -PassThru -WindowStyle Hidden
    try { $exitCode = $check.ExitCode } finally { $check.Dispose() }
    if ($exitCode -ne 0) { throw 'Самопроверка портативного EXE завершилась ошибкой.' }
    Copy-Item -LiteralPath $candidate -Destination $installer
    (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant() |
        Set-Content -LiteralPath ($installer + '.sha256') -Encoding ascii
    Complete-TarvisArtifactOutput $artifact
    Write-Host "Создан портативный EXE: $(Join-Path $out ([IO.Path]::GetFileName($installer)))"
} finally {
    try {
        if (Test-Path -LiteralPath $work) {
            $resolvedWork = (Resolve-Path -LiteralPath $work).Path
            if ($resolvedWork -eq $work -and [IO.Path]::GetDirectoryName($resolvedWork) -eq $temporaryRoot) {
                try { Remove-Item -LiteralPath $resolvedWork -Recurse -Force -ErrorAction Stop }
                catch { Write-Verbose "Windows ещё использует временные файлы сборки: $resolvedWork" }
            }
        }
    } finally { Close-TarvisArtifactOutput $artifact }
}
