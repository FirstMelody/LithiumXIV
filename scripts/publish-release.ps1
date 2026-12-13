param(
    [Parameter(Mandatory)][string]$ArtifactDir,
    [Parameter(Mandatory)][string]$Repository,
    [Parameter(Mandatory)]
    [ValidatePattern('^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$')]
    [string]$ReleaseTag
)

$ErrorActionPreference = 'Stop'
$zip = Join-Path $ArtifactDir 'LithiumXIV.zip'
$indexPath = Join-Path $ArtifactDir 'repo.json'
$indexText = Get-Content -LiteralPath $indexPath -Raw -Encoding UTF8
$decodedEntries = ConvertFrom-Json -InputObject $indexText
$entries = @($decodedEntries)
$version = [version]($ReleaseTag.Substring(1) + '.0')
$assetUrl = "https://github.com/$Repository/releases/download/$ReleaseTag/LithiumXIV.zip"
if ($entries.Count -ne 1 -or $entries[0].InternalName -ne 'LithiumXIV' -or
    $entries[0].AssemblyVersion -ne $version.ToString() -or
    $entries[0].DownloadLinkInstall -cne $assetUrl -or $entries[0].DownloadLinkUpdate -cne $assetUrl) {
    throw 'Package index does not match the release tag and repository.'
}
$zipHash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()

# Read the current feed before publishing. The Contents API checks the blob SHA on update.
$currentJson = gh api "repos/$Repository/contents/repo.json?ref=main"
if ($LASTEXITCODE -ne 0) { throw 'Could not read the published plugin index.' }
$currentFile = $currentJson | ConvertFrom-Json
$currentText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($currentFile.content))
$decodedIndex = ConvertFrom-Json -InputObject $currentText
$currentIndex = @($decodedIndex)
$currentEntry = $currentIndex | Where-Object InternalName -eq 'LithiumXIV'
if (@($currentEntry).Count -ne 1 -or !$currentEntry) { throw 'Unexpected published plugin index.' }
$currentVersion = [version]$currentEntry.AssemblyVersion
if ($version -lt $currentVersion) { throw "The plugin index already points to newer version $currentVersion." }
if ($version -eq $currentVersion -and
    ($currentEntry.DownloadLinkInstall -cne $assetUrl -or $currentEntry.DownloadLinkUpdate -cne $assetUrl)) {
    throw 'The published version already points to another asset.'
}

$releaseJson = gh release view $ReleaseTag --repo $Repository --json isDraft,assets 2>$null
if ($LASTEXITCODE -ne 0) {
    gh release create $ReleaseTag $zip --repo $Repository --verify-tag --prerelease --title "LithiumXIV $ReleaseTag" --generate-notes
    if ($LASTEXITCODE -ne 0) { throw 'Release creation failed.' }
    $releaseJson = gh release view $ReleaseTag --repo $Repository --json isDraft,assets
    if ($LASTEXITCODE -ne 0) { throw 'Could not verify the published release.' }
}
$release = $releaseJson | ConvertFrom-Json
$asset = $release.assets | Where-Object name -eq 'LithiumXIV.zip'
if ($release.isDraft -or !$asset -or $asset.state -ne 'uploaded' -or
    $asset.url -cne $assetUrl -or $asset.digest -ne "sha256:$zipHash") {
    throw 'The release asset is missing or differs from the verified build.'
}

if ($version -eq $currentVersion) {
    Write-Output "The plugin index already points to $ReleaseTag."
    return
}

# Preserve every other plugin on the shared feed, including SodiumXIV.
$merged = @(foreach ($plugin in $currentIndex) {
    if ($plugin.InternalName -eq 'LithiumXIV') { $entries[0] } else { $plugin }
})
$feed = (ConvertTo-Json -InputObject $merged -Depth 64) + [char]10
$update = @{
    branch = 'main'
    message = "Update LithiumXIV plugin index for $ReleaseTag"
    content = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($feed))
    sha = $currentFile.sha
}
$request = Join-Path $ArtifactDir 'index-update.json'
[IO.File]::WriteAllText($request, (ConvertTo-Json -InputObject $update))
gh api --method PUT "repos/$Repository/contents/repo.json" --input $request --jq .commit.html_url
if ($LASTEXITCODE -ne 0) { throw 'Release uploaded. Rerun the job to retry updating the plugin index.' }
