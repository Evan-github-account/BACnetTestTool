# Copy the project (without .venv, caches, builds and logs) to release\BACnetTestTool-source-<version> and a ZIP.
# Run from the project root:  powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\export_source.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot  # project root
$versionFile = Join-Path $root 'bacnet_tool\__init__.py'
$versionLine = Get-Content -LiteralPath $versionFile | Where-Object { $_ -match '^__version__ = "([^"]+)"$' }
if (-not $versionLine -or $versionLine.Count -gt 1) {
    throw 'Unable to determine the tool version.'
}
$version = [regex]::Match($versionLine, '^__version__ = "([0-9]+(?:\.[0-9]+)*)"$').Groups[1].Value
if (-not $version) {
    throw 'Invalid tool version.'
}
$baseDestination = Join-Path $root "release\BACnetTestTool-source-$version"
$destination = $baseDestination
$number = 2
while ((Test-Path -LiteralPath $destination) -or (Test-Path -LiteralPath "$destination.zip")) {
    $destination = "$baseDestination-$number"
    $number++
}

$rootFiles = @('run_bacnet_tool.bat', 'requirements.txt', 'README.md', '.gitignore')
$files = @($rootFiles | ForEach-Object { Join-Path $root $_ })
# CHANGELOG.md is kept locally only (not in git); include it when present
$changelog = Join-Path $root 'CHANGELOG.md'
if (Test-Path -LiteralPath $changelog -PathType Leaf) { $files += $changelog }
foreach ($entry in @(@('bacnet_tool', '*.py'), @('bacnet_tool\assets', '*.*'), @('scripts', '*.*'), @('tests', '*.py'), @('docs\images', '*.png'))) {
    $files += Get-ChildItem -LiteralPath (Join-Path $root $entry[0]) -File -Filter $entry[1] |
        Select-Object -ExpandProperty FullName
}
foreach ($file in $files) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        throw "Required file not found: $file"
    }
}
foreach ($file in $files) {
    $relative = $file.Substring($root.Length).TrimStart('\')
    $target = Join-Path $destination $relative
    $parent = Split-Path -Parent $target
    if (-not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    Copy-Item -LiteralPath $file -Destination $target
}
Compress-Archive -LiteralPath $destination -DestinationPath "$destination.zip" -CompressionLevel Optimal
Write-Host "Source distribution created: $destination"
Write-Host "ZIP archive created: $destination.zip"
