param([string]$DalamudLibPath)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$project = Join-Path $root 'src/LithiumXIV/LithiumXIV.csproj'
$buildArgs = @('build', $project, '-c', 'Release', '-nologo')
if ($DalamudLibPath) { $buildArgs += "-p:DalamudLibPath=$DalamudLibPath" }
dotnet @buildArgs
if ($LASTEXITCODE -ne 0) { throw 'LithiumXIV build failed.' }

$buildDir = Join-Path $root 'src/LithiumXIV/bin/Release'
$dll = Join-Path $buildDir 'LithiumXIV.dll'
$manifest = Join-Path $buildDir 'LithiumXIV.json'
$entry = Get-Content -LiteralPath $manifest -Raw -Encoding UTF8 | ConvertFrom-Json
$version = [Reflection.AssemblyName]::GetAssemblyName($dll).Version
if ($entry.InternalName -ne 'LithiumXIV' -or $entry.AssemblyVersion -ne $version.ToString()) {
    throw 'Manifest and DLL version do not match.'
}

$dist = Join-Path $root 'dist'
New-Item -ItemType Directory -Path $dist -Force | Out-Null
$zip = Join-Path $dist 'LithiumXIV.zip'
$files = @($dll, $manifest, (Join-Path $buildDir 'LithiumXIV.deps.json'), (Join-Path $root 'LICENSE'))
Compress-Archive -LiteralPath $files -DestinationPath $zip -CompressionLevel Optimal -Force

$tag = "v$($version.ToString(3))"
$assetUrl = "$($entry.RepoUrl)/releases/download/$tag/LithiumXIV.zip"
$entry | Add-Member -NotePropertyName DownloadLinkInstall -NotePropertyValue $assetUrl
$entry | Add-Member -NotePropertyName DownloadLinkUpdate -NotePropertyValue $assetUrl
$entry | Add-Member -NotePropertyName IsHide -NotePropertyValue $false
$entry | Add-Member -NotePropertyName IsTestingExclusive -NotePropertyValue $false
$entry | Add-Member -NotePropertyName LastUpdate -NotePropertyValue ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())

$index = ConvertTo-Json -InputObject @($entry) -Depth 8
[IO.File]::WriteAllText((Join-Path $root 'repo.json'), $index.Replace("`r`n", "`n") + "`n")
Write-Output "$tag $zip"
