param(
    [string]$DalamudLibPath,
    [ValidatePattern('^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$')]
    [string]$ReleaseTag
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$project = Join-Path $root 'src/LithiumXIV/LithiumXIV.csproj'
$buildArgs = @('build', $project, '-c', 'Release', '-nologo')
if ($DalamudLibPath) { $buildArgs += "-p:DalamudLibPath=$DalamudLibPath" }
if ($ReleaseTag) { $buildArgs += "-p:Version=$($ReleaseTag.Substring(1))" }
dotnet @buildArgs
if ($LASTEXITCODE -ne 0) { throw 'LithiumXIV build failed.' }

$buildDir = Join-Path $root 'src/LithiumXIV/bin/Release'
$dll = Join-Path $buildDir 'LithiumXIV.dll'
$manifest = Join-Path $buildDir 'LithiumXIV.json'
$entry = Get-Content -LiteralPath $manifest -Raw -Encoding UTF8 | ConvertFrom-Json
$version = [Reflection.AssemblyName]::GetAssemblyName($dll).Version
$tag = "v$($version.ToString(3))"
if ($entry.InternalName -ne 'LithiumXIV' -or ($ReleaseTag -and $ReleaseTag -cne $tag) -or
    (!$ReleaseTag -and $entry.AssemblyVersion -ne $version.ToString())) {
    throw 'Manifest, DLL and release tag do not agree.'
}

$dist = Join-Path $root 'dist'
New-Item -ItemType Directory -Path $dist -Force | Out-Null
$zip = Join-Path $dist 'LithiumXIV.zip'
$packedManifest = Join-Path $dist 'LithiumXIV.json'
$entry.AssemblyVersion = $version.ToString()
[IO.File]::WriteAllText($packedManifest, (ConvertTo-Json -InputObject $entry -Depth 8))

# Fix entry timestamps so rebuilding the same inputs gives the same release asset.
Add-Type -AssemblyName System.IO.Compression
$files = @($dll, $packedManifest, (Join-Path $buildDir 'LithiumXIV.deps.json'), (Join-Path $root 'LICENSE'))
$stream = [IO.File]::Create($zip)
try {
    $archive = [IO.Compression.ZipArchive]::new($stream, [IO.Compression.ZipArchiveMode]::Create, $true)
    try {
        foreach ($file in $files) {
            $item = $archive.CreateEntry([IO.Path]::GetFileName($file))
            $item.LastWriteTime = [DateTimeOffset]::new(2000, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
            $source = [IO.File]::OpenRead($file)
            try {
                $destination = $item.Open()
                try { $source.CopyTo($destination) }
                finally { $destination.Dispose() }
            }
            finally { $source.Dispose() }
        }
    }
    finally { $archive.Dispose() }
}
finally { $stream.Dispose() }

$assetUrl = "$($entry.RepoUrl)/releases/download/$tag/LithiumXIV.zip"
$entry | Add-Member -NotePropertyName DownloadLinkInstall -NotePropertyValue $assetUrl
$entry | Add-Member -NotePropertyName DownloadLinkUpdate -NotePropertyValue $assetUrl
$entry | Add-Member -NotePropertyName IsHide -NotePropertyValue $false
$entry | Add-Member -NotePropertyName IsTestingExclusive -NotePropertyValue $false
$entry | Add-Member -NotePropertyName LastUpdate -NotePropertyValue ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())

$index = ConvertTo-Json -InputObject @($entry) -Depth 8
[IO.File]::WriteAllText((Join-Path $dist 'repo.json'), $index.Replace([string][char]13, '') + [char]10)
Write-Output "$tag $zip"
