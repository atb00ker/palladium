param(
  [Parameter(Mandatory)] [string] $MakeNsis,
  [Parameter(Mandatory)] [string] $Output,
  [string] $Desktop = './target/release/palladium.exe',
  [string] $Firewall = './target/release/palladium-firewalld.exe',
  [ValidatePattern('^\d+\.\d+\.\d+$')] [string] $Version
)

$ErrorActionPreference = 'Stop'
if (-not $Version) {
  $config = Get-Content -LiteralPath "$PSScriptRoot/../../tauri.conf.json" -Raw | ConvertFrom-Json
  $Version = $config.version
}
$compiler = (Get-Command $MakeNsis -CommandType Application).Source
$outputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)
$desktopPath = (Resolve-Path -LiteralPath $Desktop).ProviderPath
$firewallPath = (Resolve-Path -LiteralPath $Firewall).ProviderPath
$iconPath = (Resolve-Path -LiteralPath "$PSScriptRoot/../../icons/icon.ico").ProviderPath
$managerPath = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot 'manage.ps1')).ProviderPath
$setupPath = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot 'setup.nsi')).ProviderPath
[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($outputPath)) | Out-Null

& $compiler /V2 "/DOUTPUT=$outputPath" "/DVERSION=$Version" "/DDESKTOP=$desktopPath" "/DFIREWALL=$firewallPath" `
  "/DICON=$iconPath" "/DMANAGER=$managerPath" $setupPath
if ($LASTEXITCODE -ne 0) { throw "NSIS failed to build $outputPath." }
