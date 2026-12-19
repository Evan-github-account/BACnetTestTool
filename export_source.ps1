$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$versionFile = Join-Path $root 'conformance\__init__.py'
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

$rootFiles = @(
    'bacnet_client.py', 'bacnet_ui.py', 'check_env.py', 'rw_tab.py', 'trend_tab.py',
    'ui_common.py', 'requirements.txt', 'run_bacnet_tool.bat', 'build_windows.bat',
    'export_source.ps1', 'CHANGELOG.md', 'README.md'
)
foreach ($required in @(
    'conformance\checklists\Test Specification (BTL Functionality Checklist-27.0).docx',
    'conformance\templates\Delta Template.docx',
    'assets\logo.png', 'assets\mark.png', 'assets\app.ico'
)) {
    if (-not (Test-Path -LiteralPath (Join-Path $root $required) -PathType Leaf)) {
        throw "Required file not found: $required"
    }
}
$files = @($rootFiles | ForEach-Object { Join-Path $root $_ })
foreach ($directory in @('assets', 'conformance')) {
    $files += Get-ChildItem -LiteralPath (Join-Path $root $directory) -File |
        Where-Object { $_.Extension -in @('.py', '.bat', '.md', '.png', '.ico') } |
        Select-Object -ExpandProperty FullName
}
foreach ($directory in @('conformance\checklists', 'conformance\templates')) {
    $files += Get-ChildItem -LiteralPath (Join-Path $root $directory) -File -Filter '*.docx' |
        Where-Object { -not $_.Name.StartsWith('~$') } |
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
