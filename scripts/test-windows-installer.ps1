# Run as administrator on a disposable Windows VM with no existing Palladium installation.
[CmdletBinding(DefaultParameterSetName = 'Full')]
param(
  [Parameter(Mandatory, ParameterSetName = 'Full')]
  [Parameter(Mandatory, ParameterSetName = 'Continue')] [string] $FirstInstaller,
  [Parameter(Mandatory, ParameterSetName = 'Full')]
  [Parameter(Mandatory, ParameterSetName = 'Continue')] [string] $UpgradeInstaller,
  [Parameter(Mandatory)] [string] $BrokenInstaller,
  [Parameter(Mandatory, ParameterSetName = 'Full')]
  [Parameter(Mandatory, ParameterSetName = 'Continue')] [string] $UpgradeVersion,
  [Parameter(Mandatory, ParameterSetName = 'Bootstrap')] [switch] $BootstrapOnly,
  [Parameter(Mandatory, ParameterSetName = 'Continue')] [switch] $ContinueFromBootstrap
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
. "$PSScriptRoot/windows-wfp-smoke.ps1"

$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run this test in an elevated PowerShell on a disposable Windows VM.'
}

$serviceName = 'PalladiumFirewall'
$programFiles = [Environment]::GetFolderPath('ProgramFiles')
$installPath = Join-Path $programFiles 'Palladium'
$statePath = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'PalladiumFirewall'
$desktop = Join-Path $installPath 'palladium.exe'
$firewall = Join-Path $installPath 'palladium-firewalld.exe'
$uninstaller = Join-Path $installPath 'palladium-uninstall.exe'
$shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Palladium.lnk'
$registration = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Palladium'
$system = [Environment]::SystemDirectory

function Get-SetupStages {
  Get-ChildItem -LiteralPath $programFiles -Directory -Filter '*.tmp.palladium-setup'
}

function Invoke-Setup([string] $Path, [int] $Expected = 0, [string] $InstallDirectory, [string] $Diagnostic) {
  $program = (Get-Item -LiteralPath $Path).FullName
  $arguments = if ($InstallDirectory) { "/S /D=$InstallDirectory" } else { '/S' }
  $before = @(Get-SetupStages | ForEach-Object Name)
  $setup = Start-Process -FilePath $program -ArgumentList $arguments -Wait -PassThru
  Write-Host "$(Split-Path -Leaf $program) returned exit code $($setup.ExitCode)."
  $stages = @(Get-SetupStages | Where-Object Name -NotIn $before)
  $details = foreach ($stage in $stages) {
    $log = Join-Path $stage.FullName 'failure.txt'
    if (Test-Path -LiteralPath $log -PathType Leaf) {
      $message = [IO.File]::ReadAllText($log)
      Assert-Check 'the setup diagnostic is bounded' ($message.Length -le 900)
      Write-Host "Palladium setup details: $message"
      $message
    } else {
      Write-Host "Palladium setup left staging at $($stage.FullName) without a diagnostic."
    }
  }
  if ($setup.ExitCode -eq 1 -or $setup.ExitCode -in 11..14) {
    for ($directory = [IO.DirectoryInfo]::new($programFiles); $directory; $directory = $directory.Parent) {
      $acl = Get-Acl -LiteralPath $directory.FullName
      Write-Host "Program Files preflight examined $($directory.FullName) ($($directory.Attributes)): $($acl.Sddl)"
    }
    $source = Get-Content -LiteralPath "$PSScriptRoot/../apps/dca/packaging/windows/setup.nsi" -Raw
    $command = [regex]::Match($source, '-Command "([^"]+)"').Groups[1].Value.Replace('$$', '$')
    if ($command) {
      $output = & "$system/WindowsPowerShell/v1.0/powershell.exe" -NoProfile -NonInteractive -Command $command 2>&1
      Write-Host "Native PowerShell preflight returned exit code $LASTEXITCODE. $($output -join ' ')"
    }
  }
  $programs = [IO.Path]::GetDirectoryName($shortcut)
  if ($details -match [regex]::Escape($programs)) {
    for ($directory = [IO.DirectoryInfo]::new($programs); $directory; $directory = $directory.Parent) {
      $acl = Get-Acl -LiteralPath $directory.FullName
      Write-Host "Start menu preflight examined $($directory.FullName) ($($directory.Attributes)): $($acl.Sddl)"
    }
  }
  Assert-Check "$(Split-Path -Leaf $program) exited with $Expected (got $($setup.ExitCode))" ($setup.ExitCode -eq $Expected)
  if ($Diagnostic) {
    Assert-Check 'the installer reported the expected failure' (@($details).Count -eq 1 -and $details -match $Diagnostic)
  }
}

function Assert-BrokenFirstInstall {
  $failed = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
  Assert-Check 'the failed first install left a repairable service and uninstall entry' (
    $failed.State -eq 'Stopped' -and $failed.PathName -ceq ('"{0}" service' -f $firewall) -and
    (Get-ItemProperty -LiteralPath $registration).UninstallString -ceq ('"{0}"' -f $uninstaller) -and
    (Test-Path -LiteralPath $uninstaller -PathType Leaf)
  )
  Assert-Check 'the failed first install left the desktop, shortcut and settings untouched' (
    -not (Test-Path -LiteralPath $desktop) -and -not (Test-Path -LiteralPath $shortcut) -and
    -not (Test-Path -LiteralPath $statePath)
  )
}

if ($ContinueFromBootstrap) {
  Assert-BrokenFirstInstall
} else {
  $initialService = Get-Service -Name $serviceName -ErrorAction Ignore
  if ($initialService -or (Test-Path -LiteralPath $statePath) -or (Test-Path -LiteralPath $installPath) -or
      (Test-Path -LiteralPath $registration) -or (Test-Path -LiteralPath $shortcut)) {
    throw 'Palladium is already present. Use a disposable VM with no existing Palladium files or settings.'
  }
}

function Invoke-Firewall {
  $output = & $firewall @args 2>&1 | Out-String
  if ($LASTEXITCODE -ne 0) { throw "palladium-firewalld $($args -join ' '): $($output.Trim())" }
  $output.Trim()
}

function Set-Policy {
  Invoke-Firewall @args | Out-Null
  $status = Invoke-Firewall status --json | ConvertFrom-Json
  if ($null -ne $status.pending) {
    Invoke-Firewall confirm | Out-Null
    $status = Invoke-Firewall status --json | ConvertFrom-Json
  }
  Assert-Check 'the change was confirmed' ($null -eq $status.pending)
}

function Assert-Installation([string] $Version, [ValidateSet('Running', 'Stopped')] [string] $State = 'Running') {
  $service = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
  Assert-Check "the installed SCM service is $State with its LocalSystem configuration" (
    $service.State -eq $State -and ($service.ProcessId -gt 0) -eq ($State -eq 'Running') -and
    $service.StartName -eq 'LocalSystem' -and
    $service.StartMode -eq 'Auto' -and $service.PathName -ceq ('"{0}" service' -f $firewall)
  )
  Assert-Check 'the service depends on BFE' ('BFE' -in (Get-Service $serviceName).ServicesDependedOn.Name)
  $metadata = Get-ItemProperty -LiteralPath $registration
  Assert-Check "Installed apps reports Palladium $Version" (
    $metadata.DisplayVersion -eq $Version -and $metadata.InstallLocation -ceq $installPath -and
    $metadata.UninstallString -ceq ('"{0}"' -f $uninstaller)
  )
  Assert-Check 'desktop and uninstall executables are present' (
    (Test-Path -LiteralPath $desktop -PathType Leaf) -and (Test-Path -LiteralPath $uninstaller -PathType Leaf)
  )
  $shell = New-Object -ComObject 'WScript.Shell'
  Assert-Check 'the common Start menu points to the installed desktop' (
    (Test-Path -LiteralPath $shortcut -PathType Leaf) -and $shell.CreateShortcut($shortcut).TargetPath -ieq $desktop
  )
  Assert-Check 'administrative setup did not auto-launch the desktop' (-not (Get-Process -Name 'palladium' -ErrorAction Ignore))
  $service.ProcessId
}

function Assert-PersistentPolicy {
  Assert-Check 'the saved policy stays unchanged' (
    (Get-FileHash -LiteralPath $policyFile).Hash -eq $policyHash
  )
  $filters = @(Select-Persistent (Select-Filters (Read-Wfp)))
  $layers = $filters | ForEach-Object { ([string]$_.layerKey).Trim('{}') }
  Assert-Check 'Palladium owns persistent IPv4 and IPv6 filters' (
    'FWPM_LAYER_ALE_AUTH_CONNECT_V4' -in $layers -and 'FWPM_LAYER_ALE_AUTH_CONNECT_V6' -in $layers
  )
  Assert-Block $application $allowedV4 'the saved app rule blocks an IPv4 connection'
}

function Assert-Policy {
  $status = Invoke-Firewall status --json | ConvertFrom-Json
  Assert-Check 'the same configured rule is enforcing' (
    $status.on -and $status.enforcing -and $status.apps -eq 1 -and (Invoke-Firewall list) -ceq $savedRule
  )
  Assert-PersistentPolicy
}

$scratch = New-Item -ItemType Directory -Path (Join-Path $env:TEMP "palladium-install-$([Guid]::NewGuid())")
try {
  $initial = Read-Wfp
  Assert-Removed $initial
  $windowsFilters = @(Read-WindowsFilters $initial)
  Assert-Check 'Windows Firewall owns persistent filters before installation' ($windowsFilters.Count -gt 0)

  $redirect = New-Item -ItemType Directory -Path (Join-Path $scratch.FullName 'redirected files')
  if (-not $ContinueFromBootstrap) {
    # A junction at the fixed destination must never direct administrative file writes elsewhere.
    New-Item -ItemType Junction -Path $installPath -Target $redirect.FullName | Out-Null
    try {
      Invoke-Setup $BrokenInstaller 20 -Diagnostic 'Preflight failed. Palladium found an unexpected file type'
      Assert-Check 'the installer refused a redirected install root' (
        @(Get-ChildItem -LiteralPath $redirect.FullName -Force).Count -eq 0 -and
        -not (Get-Service -Name $serviceName -ErrorAction Ignore)
      )
    } finally {
      [IO.Directory]::Delete($installPath)
    }

    $foreignPath = '"{0}\cmd.exe" /c exit 0' -f $system
    $foreign = New-Service -Name $serviceName -BinaryPathName $foreignPath -StartupType Manual
    $foreign.Dispose()
    try {
      Invoke-Setup $BrokenInstaller 20 -Diagnostic "Preflight failed. A Windows service called $serviceName has a different configuration"
      $service = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
      Assert-Check 'an unrelated service using the name was left alone' (
        $service.PathName -ceq $foreignPath -and $service.State -eq 'Stopped' -and
        -not (Test-Path -LiteralPath $installPath)
      )
    } finally {
      & "$system/sc.exe" delete $serviceName | Out-Null
      Assert-Check 'the foreign service fixture was removed' ($LASTEXITCODE -eq 0)
    }

    # A first payload may fail both to start and to run its own cleanup. A later
    # installer needs enough protected metadata to identify and repair this copy.
    Invoke-Setup $BrokenInstaller 22 -Diagnostic 'Provisioning failed.*Recovery failed.*cleanup failed'
    Assert-BrokenFirstInstall
    Assert-Removed (Read-Wfp)
  }
  if ($BootstrapOnly) { return }

  Invoke-Setup $FirstInstaller -InstallDirectory $redirect.FullName
  Assert-Check 'the setup directory cannot be redirected from the command line' (
    @(Get-ChildItem -LiteralPath $redirect.FullName -Force).Count -eq 0
  )
  $firstProcess = Assert-Installation '0.0.0'
  $fresh = Invoke-Firewall status --json | ConvertFrom-Json
  Assert-Check 'enforcement is off on a clean installation' (-not $fresh.on -and -not $fresh.enforcing -and $fresh.apps -eq 0)

  $application = Join-Path $scratch.FullName 'blocked-client.exe'
  Copy-Item -LiteralPath "$system/curl.exe" -Destination $application
  Assert-Connect $application $allowedV4 'the app reaches the pinned IPv4 destination before blocking'
  Set-Policy block $application
  Set-Policy on
  $savedRule = Invoke-Firewall list
  Assert-Check 'the saved rule names the test executable' (($savedRule | ConvertFrom-Json).apps[0].app -ieq $application)
  $policyFile = Join-Path $statePath 'firewall.json'
  $policyHash = (Get-FileHash -LiteralPath $policyFile).Hash
  $firstBinary = (Get-FileHash -LiteralPath $firewall).Hash
  Assert-Policy

  Invoke-Setup $BrokenInstaller 21 -Diagnostic 'Provisioning failed.*sc.exe start PalladiumFirewall failed'
  $restoredProcess = Assert-Installation '0.0.0'
  Assert-Check 'a failed replacement restarted the original service binary' (
    $restoredProcess -ne $firstProcess -and (Get-FileHash -LiteralPath $firewall).Hash -eq $firstBinary
  )
  Assert-Policy

  Invoke-Setup $UpgradeInstaller
  $upgradedProcess = Assert-Installation $UpgradeVersion
  Assert-Check 'the upgrade restarted the service' ($upgradedProcess -ne $restoredProcess)
  Assert-Policy

  Invoke-Setup $UpgradeInstaller
  $repairedProcess = Assert-Installation $UpgradeVersion
  Assert-Check 'repair restarted the service' ($repairedProcess -ne $upgradedProcess)
  Assert-Policy

  Stop-Service -Name $serviceName
  Assert-Installation $UpgradeVersion -State Stopped | Out-Null
  Assert-PersistentPolicy
  # A child key makes Windows refuse the final nonrecursive removal of the Installed apps entry.
  $childKey = Join-Path $registration 'PalladiumRollbackProbe'
  New-Item -Path $childKey | Out-Null
  try {
    # NSIS's uninstall launcher returns after spawning its worker. Check the worker's diagnostic.
    Invoke-Setup $uninstaller -Diagnostic '^Provisioning failed\. Palladium could not remove its Installed apps entry\.'
    Assert-Check 'failed uninstall kept the unrelated registration subkey' (Test-Path -LiteralPath $childKey)
    Assert-Installation $UpgradeVersion -State Stopped | Out-Null
    Assert-PersistentPolicy
  } finally {
    if (Test-Path -LiteralPath $childKey) { Remove-Item -LiteralPath $childKey }
  }

  $unowned = Join-Path $installPath 'keep.txt'
  Set-Content -LiteralPath $unowned -Value 'Unrelated file'
  $acl = Get-Acl -LiteralPath $unowned
  $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
  Set-Acl -LiteralPath $unowned -AclObject $acl
  for ($pass = 0; $pass -lt 2; $pass++) {
    Invoke-Setup $uninstaller
    Assert-Check 'uninstall removed the service, registration, shortcut and shipped executables' (
      -not (Get-Service -Name $serviceName -ErrorAction Ignore) -and -not (Test-Path -LiteralPath $registration) -and
      -not (Test-Path -LiteralPath $shortcut) -and -not (Test-Path -LiteralPath $desktop) -and
      -not (Test-Path -LiteralPath $firewall) -and -not (Test-Path -LiteralPath $uninstaller)
    )
    Assert-Check 'uninstall kept the saved rules and unowned file' (
      (Get-FileHash -LiteralPath $policyFile).Hash -eq $policyHash -and (Get-Content -LiteralPath $unowned) -eq 'Unrelated file'
    )
    $after = Read-Wfp
    Assert-Removed $after
    $windowsAfter = @(Read-WindowsFilters $after)
    Assert-Check 'the original Windows Firewall filters are still present' (@($windowsFilters | Where-Object {
      $_ -notin $windowsAfter
    }).Count -eq 0)
    Assert-Connect $application $allowedV4 'the previously blocked app reaches the same destination after uninstall'

    if ($pass -eq 0) {
      Invoke-Setup $UpgradeInstaller
      Assert-Installation $UpgradeVersion | Out-Null
      Assert-Check 'reinstallation left the unowned file in place' ((Get-Content -LiteralPath $unowned) -eq 'Unrelated file')
      Assert-Policy
    }
  }
} finally {
  Remove-Item -LiteralPath $scratch.FullName -Recurse -Force
}
