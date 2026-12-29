param(
  [Parameter(Mandatory)] [ValidateSet('install', 'uninstall')] [string] $Action,
  [Parameter(Mandatory)] [ValidatePattern('^\d+\.\d+\.\d+$')] [string] $Version
)

$ErrorActionPreference = 'Stop'
# Use only Windows built-in PowerShell modules in the elevated process.
$env:PSModulePath = "$PSHOME\Modules"
$stage = $PSScriptRoot
$programFiles = [Environment]::GetFolderPath('ProgramFiles')
$installPath = Join-Path $programFiles 'Palladium'
$desktop = Join-Path $installPath 'palladium.exe'
$firewall = Join-Path $installPath 'palladium-firewalld.exe'
$uninstaller = Join-Path $installPath 'palladium-uninstall.exe'
$shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Palladium.lnk'
$sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
$serviceName = 'PalladiumFirewall'
$serviceCommand = '"{0}" service' -f $firewall
$uninstallCommand = '"{0}"' -f $uninstaller
$registration = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Palladium'
$registry = [Microsoft.Win32.Registry]::LocalMachine
$trustedSids = 'S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$timeout = [TimeSpan]::FromSeconds(45)
$phase = 'Preflight'

function Test-TrustedPath([string] $Path, [bool] $Directory, [int] $WriteMask, [string[]] $TrustedWriters = $trustedSids) {
  try {
    $attributes = [IO.File]::GetAttributes($Path)
  } catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] {
    return $false
  }
  if (($attributes -band [IO.FileAttributes]::ReparsePoint) -or
      ([bool]($attributes -band [IO.FileAttributes]::Directory) -ne $Directory)) {
    throw "Palladium found an unexpected file type at $Path."
  }
  $entry = if ($Directory) { [IO.DirectoryInfo]::new($Path) } else { [IO.FileInfo]::new($Path) }
  $descriptor = $entry.GetAccessControl().GetSecurityDescriptorBinaryForm()
  $acl = [Security.AccessControl.RawSecurityDescriptor]::new($descriptor, 0)
  if ($acl.Owner.Value -notin $trustedSids -or $acl.DiscretionaryAcl.Count -eq 0) {
    throw "Palladium found an untrusted owner or permissions at $Path."
  }
  foreach ($rule in $acl.DiscretionaryAcl) {
    # Windows PowerShell cannot apply bitwise operators directly to byte-backed ACE flags.
    $inheritOnly = [int]$rule.AceFlags -band [int][Security.AccessControl.AceFlags]::InheritOnly
    $aceType = [int]$rule.AceType
    if ($inheritOnly -or $aceType -eq [int][Security.AccessControl.AceType]::AccessDenied) {
      continue
    }
    if ($aceType -ne [int][Security.AccessControl.AceType]::AccessAllowed -or
        (($rule.AccessMask -band $WriteMask) -and $rule.SecurityIdentifier.Value -notin $TrustedWriters)) {
      throw "Palladium found untrusted write permissions at $Path."
    }
  }
  return $true
}

function Assert-TrustedDirectory([string] $Path, [string[]] $TrustedWriters = $trustedSids) {
  $ancestors = [Collections.Generic.Stack[IO.DirectoryInfo]]::new()
  for ($directory = [IO.DirectoryInfo]::new($Path); $directory; $directory = $directory.Parent) {
    $ancestors.Push($directory)
  }
  foreach ($directory in $ancestors) {
    # Ancestors can allow creating sibling folders, but cannot allow replacing this path.
    $writeMask = if ($directory.FullName -eq $Path) { 0x500d0156 } else { 0x500d0040 }
    if (-not (Test-TrustedPath $directory.FullName $true $writeMask $TrustedWriters)) {
      throw "Palladium could not find the trusted directory $Path."
    }
  }
}

function Invoke-Native([string] $File, [string[]] $Arguments, [int[]] $Success = @(0)) {
  # Windows PowerShell can surface redirected native stderr as nonterminating errors.
  $ErrorActionPreference = 'Continue'
  $global:LASTEXITCODE = $null
  $output = & $File @Arguments 2>&1
  $code = $global:LASTEXITCODE
  if ($null -eq $code -or $code -notin $Success) {
    throw "$([IO.Path]::GetFileName($File)) $($Arguments -join ' ') failed ($code). $($output -join ' ')"
  }
  $output
}

function Assert-DesktopClosed {
  if (Get-Process -Name 'palladium' -ErrorAction SilentlyContinue) {
    throw 'Close all Palladium windows before installing or uninstalling Palladium.'
  }
}

function Get-OwnedService([bool] $Registered) {
  $key = $registry.OpenSubKey("SYSTEM\CurrentControlSet\Services\$serviceName")
  if (-not $key) { return }
  try {
    $dependencies = @($key.GetValue('DependOnService'))
    if (-not $Registered -or
        $key.GetValue('ImagePath', '', 'DoNotExpandEnvironmentNames') -cne $serviceCommand -or
        $key.GetValue('ObjectName') -ne 'LocalSystem' -or $key.GetValue('Type') -ne 16 -or
        $key.GetValue('Start') -ne 2 -or $dependencies.Count -ne 1 -or $dependencies[0] -ne 'BFE') {
      throw "A Windows service called $serviceName has a different configuration. Palladium setup did not change it."
    }
  } finally {
    $key.Dispose()
  }
  Get-Service -Name $serviceName
}

function Register-Service {
  $service = New-Service -Name $serviceName -BinaryPathName $serviceCommand -DisplayName 'Palladium Firewall' `
    -StartupType Automatic -DependsOn 'BFE'
  $service.Dispose()
}

function Stop-Firewall {
  $service = Get-Service -Name $serviceName
  try {
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    while ($deadline.Elapsed -lt $timeout) {
      $service.Refresh()
      if ($service.Status -eq 'Stopped') { return }
      if ($service.Status -in 'Running', 'Paused') {
        # sc stop sends a control only to this service, leaving any dependent services alone.
        Invoke-Native $sc @('stop', $serviceName) @(0, 1061, 1062) | Out-Null
      }
      Start-Sleep -Milliseconds 250
    }
    throw 'The Palladium service did not stop in time.'
  } finally {
    $service.Dispose()
  }
}

function Start-Firewall {
  Invoke-Native $sc @('start', $serviceName) @(0, 1056) | Out-Null
  $service = Get-Service -Name $serviceName
  try { $service.WaitForStatus('Running', $timeout) } finally { $service.Dispose() }
  $status = Invoke-Native $firewall @('status', '--json') | ConvertFrom-Json
  if ($status.on -isnot [bool] -or $status.enforcing -isnot [bool] -or $status.on -ne $status.enforcing) {
    throw 'The Palladium service did not report a healthy firewall through its named pipe.'
  }
}

function Wait-ServiceRemoved {
  $deadline = [Diagnostics.Stopwatch]::StartNew()
  while ($deadline.Elapsed -lt $timeout) {
    & $sc query $serviceName | Out-Null
    if ($LASTEXITCODE -eq 1060) { return }
    Start-Sleep -Milliseconds 250
  }
  throw 'Windows has not removed the Palladium service. Close the Services console and try again.'
}

function Move-Tracked([string] $From, [string] $To) {
  [IO.File]::Move($From, $To)
  $moves.Push(@($To, $From))
}

function Save-Previous([string] $Path) {
  if ([IO.File]::Exists($Path)) {
    $name = [IO.Path]::GetFileName($Path)
    $backup = Join-Path $stage "previous-$name"
    Move-Tracked $Path $backup
    $backups.Add($backup)
  }
}

function Publish-File([string] $Path) {
  $source = Join-Path $stage ([IO.Path]::GetFileName($Path))
  $acl = [Security.AccessControl.FileSecurity]::new()
  $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;GRGX;;;BU)')
  [IO.File]::SetAccessControl($source, $acl)
  Save-Previous $Path
  Move-Tracked $source $Path
}

function Assert-Registration {
  $key = $registry.OpenSubKey($registration)
  if (-not $key) { return $false }
  try {
    if ($key.GetValue('InstallLocation') -cne $installPath -or
        $key.GetValue('UninstallString') -cne $uninstallCommand) {
      throw 'A different program owns the Palladium Installed apps entry.'
    }
    return $true
  } finally {
    $key.Dispose()
  }
}

function Publish-Registration([bool] $Registered) {
  $key = $registry.CreateSubKey($registration)
  try {
    if (-not $Registered) {
      $key.SetValue('DisplayName', 'Palladium')
      $key.SetValue('InstallLocation', $installPath)
      $key.SetValue('UninstallString', $uninstallCommand)
      $key.SetValue('DisplayIcon', ('"{0}",0' -f $desktop))
      $key.SetValue('NoModify', 1)
      $key.SetValue('NoRepair', 1)
    }
    $key.SetValue('DisplayVersion', $Version)
  } finally {
    $key.Dispose()
  }
}

function Invoke-Setup {
  if (-not [Environment]::Is64BitProcess -or [IO.Directory]::GetParent($stage).FullName -cne $programFiles) {
    throw 'Palladium setup requires a staging folder in native Program Files.'
  }
  Assert-TrustedDirectory $stage
  # Windows can grant its built-in local Administrator delete rights on Common Programs.
  # The local RID 500 account always belongs to Administrators, including after a rename.
  $localAdministrator = @(Get-LocalUser | Where-Object { $_.SID.Value.EndsWith('-500', [StringComparison]::Ordinal) })
  $shortcutWriters = $trustedSids + @($localAdministrator | ForEach-Object { $_.SID.Value })
  Assert-TrustedDirectory ([IO.Path]::GetDirectoryName($shortcut)) $shortcutWriters
  Assert-DesktopClosed
  $registered = Assert-Registration
  $hasDirectory = Test-TrustedPath $installPath $true 0x500d0156
  if ($Action -eq 'uninstall' -and -not $registered) { throw 'Palladium is not registered in Installed apps.' }
  foreach ($path in @($desktop, $firewall, $uninstaller)) {
    if ((Test-TrustedPath $path $false 0x500d0156) -and -not $registered) {
      throw "A different installation owns $path."
    }
  }
  if ($hasDirectory) {
    # Windows resolves some DLLs from beside the service executable before it can run any code.
    foreach ($entry in [IO.DirectoryInfo]::new($installPath).EnumerateFileSystemInfos()) {
      $null = Test-TrustedPath $entry.FullName ($entry -is [IO.DirectoryInfo]) 0x500d0156
    }
  }

  $shell = New-Object -ComObject 'WScript.Shell'
  if (Test-TrustedPath $shortcut $false 0x500d0156) {
    if (-not $registered -or $shell.CreateShortcut($shortcut).TargetPath -ine $desktop) {
      throw 'A different program owns the Palladium Start menu shortcut.'
    }
  }
  $service = Get-OwnedService $registered
  $wasRunning = $false
  if ($service) {
    try { $wasRunning = $service.Status -ne 'Stopped' } finally { $service.Dispose() }
  }

  if ($Action -eq 'install') {
    $link = $shell.CreateShortcut((Join-Path $stage 'Palladium.lnk'))
    $link.TargetPath = $desktop
    $link.WorkingDirectory = $installPath
    $link.Save()
  } elseif (-not [IO.File]::Exists($firewall)) {
    throw 'The firewall binary is missing. Run the Palladium installer again before uninstalling.'
  }

  $script:phase = 'Provisioning'
  $moves = [Collections.Generic.Stack[string[]]]::new()
  $backups = [Collections.Generic.List[string]]::new()
  $createdDirectory = $newService = $started = $deletedService = $newRegistration = $false
  $cleanupAttempted = $false
  try {
    if (-not $hasDirectory) {
      $acl = [Security.AccessControl.DirectorySecurity]::new()
      $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;GRGX;;;BU)')
      [IO.Directory]::CreateDirectory($installPath, $acl) | Out-Null
      $createdDirectory = $true
    }
    # Remove the launch target before stopping SCM so it cannot be opened during maintenance.
    Save-Previous $desktop
    Assert-DesktopClosed
    if ($service) { Stop-Firewall }

    if ($Action -eq 'install') {
      Publish-File $firewall
      if (-not $service) {
        Register-Service
        $newService = $true
      }
      # Keep a way to repair a first install if neither its service nor its cleanup command runs.
      if (-not $registered) {
        Publish-File $uninstaller
        $newRegistration = $true
        Publish-Registration $false
      }
      $started = $true
      Start-Firewall
      Publish-File $desktop
      Publish-File $shortcut
      if ($registered) {
        Publish-File $uninstaller
        Publish-Registration $true
      }
    } else {
      if ($service) {
        Invoke-Native $sc @('delete', $serviceName) | Out-Null
        $deletedService = $true
        Wait-ServiceRemoved
      }
      foreach ($path in @($firewall, $uninstaller, $shortcut)) { Save-Previous $path }
      # Persistent filters stay in place until the service and its files can be removed.
      $maintenanceBinary = Join-Path $stage ('previous-' + [IO.Path]::GetFileName($firewall))
      $cleanupAttempted = $true
      Invoke-Native $maintenanceBinary @('cleanup') | Out-Null
      try {
        $registry.DeleteSubKey($registration)
      } catch {
        throw [InvalidOperationException]::new(
          "Palladium could not remove its Installed apps entry. $($_.Exception.Message)", $_.Exception
        )
      }
    }
  } catch {
    $problem = $_
    try {
      if ($started) { Stop-Firewall }
      if ($newService) {
        if (-not $registered -and $started) { Invoke-Native $firewall @('cleanup') | Out-Null }
        Invoke-Native $sc @('delete', $serviceName) | Out-Null
        Wait-ServiceRemoved
      }
      foreach ($move in $moves) { [IO.File]::Move($move[0], $move[1]) }
      if ($newRegistration) { $registry.DeleteSubKey($registration, $false) }
      if ($createdDirectory) { [IO.Directory]::Delete($installPath) }
      if ($deletedService) {
        Wait-ServiceRemoved
        Register-Service
      }
      if ($wasRunning -or $cleanupAttempted) {
        # Starting reapplies the confirmed policy. A stopped service still owns its persistent filters.
        $temporaryService = -not $service
        if ($temporaryService) { Register-Service }
        try {
          Start-Firewall
        } finally {
          if (-not $wasRunning) { Stop-Firewall }
          if ($temporaryService) {
            Invoke-Native $sc @('delete', $serviceName) | Out-Null
            Wait-ServiceRemoved
          }
        }
      }
    } catch {
      $recovery = [InvalidOperationException]::new("$problem Recovery failed. $_")
      $recovery.Data['KeepStage'] = $true
      throw $recovery
    }
    throw $problem
  }

  try {
    if ($Action -eq 'uninstall' -and @([IO.Directory]::EnumerateFileSystemEntries($installPath)).Count -eq 0) {
      [IO.Directory]::Delete($installPath)
    }
    foreach ($backup in $backups) { [IO.File]::Delete($backup) }
  } catch {
    $recovery = [InvalidOperationException]::new("Palladium setup completed, but could not remove old files. $_")
    $recovery.Data['KeepStage'] = $true
    throw $recovery
  }
}

try {
  $security = [Security.AccessControl.MutexSecurity]::new()
  $security.SetSecurityDescriptorSddlForm('D:P(A;;GA;;;BA)(A;;GA;;;SY)')
  $created = $false
  $lock = [Threading.Mutex]::new($false, 'Global\Palladium.Setup', [ref] $created, $security)
  try {
    try { $acquired = $lock.WaitOne(0) } catch [Threading.AbandonedMutexException] { $acquired = $true }
    if (-not $acquired) { throw 'Another Palladium installer is already running.' }
    try { Invoke-Setup } finally { $lock.ReleaseMutex() }
  } finally {
    $lock.Dispose()
  }
} catch {
  $message = ("$phase failed. $($_.Exception.Message) (setup line $($_.InvocationInfo.ScriptLineNumber))" -replace '[\r\n]+', ' ')
  [IO.File]::WriteAllText(
    (Join-Path $stage 'failure.txt'), $message.Substring(0, [Math]::Min($message.Length, 900)), [Text.Encoding]::Unicode
  )
  if ($_.Exception.Data['KeepStage']) { exit 22 }
  if ($phase -eq 'Provisioning') { exit 21 }
  exit 20
}
