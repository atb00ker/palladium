# Run as administrator on a disposable Windows VM with direct internet access.
# Registers and removes a temporary service and its WFP filters.
[CmdletBinding()]
param(
  [Parameter(Mandatory)] [string] $Binary
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run this test in an elevated PowerShell on a disposable Windows VM.'
}

$firewall = (Get-Item -LiteralPath $Binary).FullName
$serviceName = 'PalladiumFirewall'
$statePath = Join-Path $env:ProgramData 'PalladiumFirewall'
$provider = '867beda0-1f11-4298-8ce7-019ede1445ae'
$sublayer = '942dfa36-e82e-4d20-a119-d1bdce79ba32'
$layers = @(
  'FWPM_LAYER_ALE_AUTH_CONNECT_V4'
  'FWPM_LAYER_ALE_AUTH_CONNECT_V6'
  'FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4'
  'FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6'
)

function Assert-Check([string] $description, [bool] $passed) {
  if (-not $passed) { throw $description }
  Write-Host "Passed: $description"
}

function Invoke-Firewall {
  $output = & $firewall @args 2>&1 | Out-String
  if ($LASTEXITCODE -ne 0) { throw "palladium-firewalld $($args -join ' '): $($output.Trim())" }
  $output
}

function Set-Policy {
  Write-Host (Invoke-Firewall @args).Trim()
  $status = Invoke-Firewall status --json | ConvertFrom-Json
  if ($null -ne $status.pending) {
    Write-Host (Invoke-Firewall confirm).Trim()
    $status = Invoke-Firewall status --json | ConvertFrom-Json
    Assert-Check 'the change was confirmed from the same logon' ($null -eq $status.pending)
  }
  $status
}

function Read-Wfp {
  $path = Join-Path $scratch.FullName 'wfp-state.xml'
  Remove-Item -LiteralPath $path -ErrorAction Ignore
  & netsh.exe wfp show state "file=$path" | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'netsh wfp show state failed.' }
  # netsh can append a separate diagnostics root after the WFP state document.
  $raw = [System.IO.File]::ReadAllText($path)
  $start = $raw.IndexOf('<wfpstate>', [StringComparison]::Ordinal)
  $end = $raw.IndexOf('</wfpstate>', [StringComparison]::Ordinal)
  if ($start -lt 0 -or $end -lt $start) { throw 'The state dump did not contain a complete WFP document.' }
  $document = [System.IO.StringReader]::new($raw.Substring($start, $end - $start + '</wfpstate>'.Length))
  $settings = [System.Xml.XmlReaderSettings]::new()
  $settings.CheckCharacters = $false
  $reader = [System.Xml.XmlReader]::Create($document, $settings)
  try {
    $snapshot = [System.Xml.XmlDocument]::new()
    $snapshot.Load($reader)
  } finally {
    $reader.Dispose()
    $document.Dispose()
  }
  if ($null -eq $snapshot.SelectSingleNode('/wfpstate/layers/item/filters/item')) {
    throw 'The WFP state dump did not contain any filters.'
  }
  $snapshot
}

function Select-Filters([xml] $snapshot) {
  $snapshot.SelectNodes('/wfpstate/layers/item/filters/item') | Where-Object {
    ([string]$_.providerKey).Trim('{}') -eq $provider -or
    ([string]$_.subLayerKey).Trim('{}') -eq $sublayer
  }
}

function Select-Persistent($filters) {
  $filters | Where-Object { 'FWPM_FILTER_FLAG_PERSISTENT' -in $_.SelectNodes('flags/item').InnerText }
}

function Read-WindowsFilters([xml] $snapshot) {
  $windowsProviders = 'FWPM_PROVIDER_MPSSVC_WF', 'decc16ca-3f33-4346-be1e-8fb4ae0f3d62'
  $snapshot.SelectNodes("/wfpstate/layers/item/filters/item[flags/item='FWPM_FILTER_FLAG_PERSISTENT']") |
    Where-Object { ([string]$_.providerKey).Trim('{}') -in $windowsProviders } |
    ForEach-Object { [string]$_.filterKey }
}

function Assert-Removed([xml] $snapshot) {
  Assert-Check 'no Palladium filter remains' (@(Select-Filters $snapshot).Count -eq 0)
  $providers = @($snapshot.SelectNodes('/wfpstate/providers/item/providerKey') | ForEach-Object {
    $_.InnerText.Trim('{}')
  })
  $sublayers = @($snapshot.SelectNodes('/wfpstate/subLayers/item/subLayerKey') | ForEach-Object {
    $_.InnerText.Trim('{}')
  })
  Assert-Check 'the WFP snapshot includes other providers and sublayers' ($providers.Count -gt 0 -and $sublayers.Count -gt 0)
  Assert-Check 'the Palladium provider and sublayer are absent' ($provider -notin $providers -and $sublayer -notin $sublayers)
}

function Invoke-Probe([string] $app, [string[]] $endpoint) {
  $output = & $app --noproxy '*' --silent --show-error --output NUL --connect-timeout 4 --max-time 8 @endpoint 2>&1
  [PSCustomObject]@{ Code = $LASTEXITCODE; Message = ($output -join ' ') }
}

function Assert-Connect([string] $app, [string[]] $endpoint, [string] $description) {
  $result = Invoke-Probe $app $endpoint
  Assert-Check "$description (curl $($result.Code)) $($result.Message)" ($result.Code -eq 0)
}

function Assert-Block([string] $app, [string[]] $endpoint, [string] $description) {
  $result = Invoke-Probe $app $endpoint
  Assert-Check "$description (curl $($result.Code)) $($result.Message)" ($result.Code -in 7, 28)
}

function Test-Activity($status) {
  Assert-Check 'the service reports both Windows Activity capabilities' (
    $status.activity_connections_available -is [bool] -and $status.activity_allowed_supported -is [bool]
  )
  $deadline = (Get-Date).AddSeconds(10)
  do {
    $activity = Invoke-Firewall activity --json | ConvertFrom-Json
    $entries = $activity.entries
    $blockedEntry = @($entries | Where-Object { $_.kind -eq 'blocked' -and $_.app -eq $blocked -and
      $_.destination -eq '1.1.1.1' -and $_.reason -eq 'app' })
    $limitedEntry = @($entries | Where-Object { $_.kind -eq 'blocked' -and $_.app -eq $limited -and
      $_.destination -eq '8.8.8.8' -and $_.reason -eq 'sites' })
    if (-not $status.activity_connections_available -or ($blockedEntry.Count -gt 0 -and $limitedEntry.Count -gt 0)) { break }
    Start-Sleep -Milliseconds 250
  } while ((Get-Date) -lt $deadline)

  $changes = @($entries | Where-Object { $_.kind -eq 'change' } | ForEach-Object { $_.change })
  Assert-Check 'Activity records rule changes and activation' ('rules' -in $changes -and 'firewall_on' -in $changes)
  if ($status.activity_connections_available) {
    Assert-Check 'Activity attributes WFP blocks to the app and reason' ($blockedEntry.Count -gt 0 -and $limitedEntry.Count -gt 0)
  } else {
    Write-Host 'The service reports that WFP connection events are unavailable on this machine.'
  }
  $allowedEntries = @($entries | Where-Object { $_.kind -eq 'allowed' })
  if (-not $status.activity_allowed_supported) {
    Assert-Check 'Activity reports allowed recording off when WFP allows are unavailable' ($activity.settings.allowed -eq $false)
    Assert-Check 'Activity has no allowed entries when WFP allows are unavailable' ($allowedEntries.Count -eq 0)
  } else {
    $observed = @($allowedEntries | Where-Object { $_.app -eq $limited -and $_.destination -eq '1.1.1.1' })
    Write-Host "Observed $($observed.Count) Activity rows for the limited app's allowed IPv4 destination."
  }
}

if ((Get-Service -Name $serviceName -ErrorAction Ignore) -or (Test-Path -LiteralPath $statePath)) {
  throw 'Palladium is already present. Use a disposable VM with no existing Palladium service or state.'
}

$scratch = New-Item -ItemType Directory -Path (Join-Path $env:TEMP "palladium-firewall-$([Guid]::NewGuid())")
$registered = $false
try {
  $initial = Read-Wfp
  Assert-Removed $initial
  $windowsFilters = @(Read-WindowsFilters $initial)
  Assert-Check 'the WFP snapshot contains Windows Firewall filters' ($windowsFilters.Count -gt 0)

  # Copies provide distinct WFP application identities and avoid affecting the runner's programs.
  $blocked, $limited, $dnsLimited, $free = foreach ($name in 'blocked', 'limited', 'dns-limited', 'free') {
    $path = Join-Path $scratch.FullName "$name.exe"
    Copy-Item -LiteralPath "$env:SystemRoot\System32\curl.exe" -Destination $path
    (Get-Item -LiteralPath $path).FullName
  }
  # Pin addresses for the CIDR probes while retaining ordinary HTTPS certificate checks.
  $allowedV4 = @('-4', '--resolve', 'cloudflare-dns.com:443:1.1.1.1', 'https://cloudflare-dns.com/')
  $otherV4 = @('-4', '--resolve', 'dns.google:443:8.8.8.8', 'https://dns.google/')
  $allowedV6 = @('-6', '--resolve', 'cloudflare-dns.com:443:[2606:4700:4700::1111]', 'https://cloudflare-dns.com/')
  $otherV6 = @('-6', '--resolve', 'dns.google:443:[2001:4860:4860::8888]', 'https://dns.google/')
  $hasIpv6 = @(Get-NetRoute -AddressFamily IPv6 -DestinationPrefix '::/0' -ErrorAction SilentlyContinue).Count -gt 0
  Assert-Connect $blocked $allowedV4 'the block fixture reaches the IPv4 destination before activation'
  Assert-Connect $limited $allowedV4 'the limit fixture reaches its allowed IPv4 destination before activation'
  Assert-Connect $limited $otherV4 'the limit fixture reaches the other IPv4 destination before activation'
  Assert-Connect $dnsLimited $allowedV4 'the DNS fixture reaches its IPv4 destination before activation'
  if ($hasIpv6) {
    Assert-Connect $blocked $allowedV6 'the block fixture reaches the IPv6 destination before activation'
    Assert-Connect $limited $allowedV6 'the limit fixture reaches its allowed IPv6 destination before activation'
    Assert-Connect $limited $otherV6 'the limit fixture reaches the other IPv6 destination before activation'
  } else {
    Write-Host 'No default IPv6 route. Checking IPv6 WFP filters and skipping IPv6 traffic probes.'
  }

  New-Service -Name $serviceName -BinaryPathName ('"{0}" service' -f $firewall) -StartupType Manual | Out-Null
  $registered = $true
  Start-Service -Name $serviceName
  $status = Invoke-Firewall status --json | ConvertFrom-Json
  Assert-Check 'the new service starts with enforcement off' ($status.on -eq $false -and $status.enforcing -eq $false -and $status.apps -eq 0)

  Set-Policy block $blocked | Out-Null
  Set-Policy limit $limited '1.1.1.1/32' '2606:4700:4700::1111/128' | Out-Null
  Set-Policy limit $dnsLimited 'one.one.one.one' | Out-Null
  $status = Set-Policy on
  Assert-Check 'the service reports the three rules enforcing' (
    $status.on -eq $true -and $status.enforcing -eq $true -and $status.apps -eq 3
  )

  $unsupported = & $firewall except $blocked 'example.com' 2>&1 | Out-String
  Assert-Check 'the service rejects unsupported policy without staging it' (
    $LASTEXITCODE -ne 0 -and $unsupported -match 'unavailable on Windows'
  )
  $status = Invoke-Firewall status --json | ConvertFrom-Json
  Assert-Check 'the confirmed rules stay active after a rejected change' (
    $status.enforcing -eq $true -and $status.apps -eq 3 -and $null -eq $status.pending
  )

  $deadline = (Get-Date).AddSeconds(30)
  do {
    $dnsProbe = Invoke-Probe $dnsLimited $allowedV4
    if ($dnsProbe.Code -eq 0) { break }
    Start-Sleep -Milliseconds 250
  } while ((Get-Date) -lt $deadline)
  Assert-Check "the DNS-only rule grants its resolved IPv4 destination (curl $($dnsProbe.Code))" ($dnsProbe.Code -eq 0)
  Assert-Block $dnsLimited $otherV4 'the DNS-only rule blocks the other IPv4 destination'

  $active = Read-Wfp
  $filters = @(Select-Filters $active)
  $persistent = @(Select-Persistent $filters)
  $filterLayers = @($persistent | ForEach-Object { ([string]$_.layerKey).Trim('{}') })
  foreach ($layer in $layers) {
    Assert-Check "Palladium installed a $layer filter" ($layer -in $filterLayers)
  }
  Assert-Check 'all Palladium filters use its sublayer' (@($filters | Where-Object {
    ([string]$_.subLayerKey).Trim('{}') -eq $sublayer
  }).Count -eq $filters.Count)
  Assert-Check 'persistent filters use the Palladium provider' (@($persistent | Where-Object {
    ([string]$_.providerKey).Trim('{}') -eq $provider
  }).Count -eq $persistent.Count)

  Assert-Block $blocked $allowedV4 'the blocked app cannot reach the IPv4 destination'
  Assert-Connect $limited $allowedV4 'the limited app reaches its allowed IPv4 destination'
  Assert-Block $limited $otherV4 'the limited app cannot reach the other IPv4 destination'
  Assert-Connect $free $otherV4 'the app without a rule reaches the other IPv4 destination'
  if ($hasIpv6) {
    Assert-Block $blocked $allowedV6 'the blocked app cannot reach the IPv6 destination'
    Assert-Connect $limited $allowedV6 'the limited app reaches its allowed IPv6 destination'
    Assert-Block $limited $otherV6 'the limited app cannot reach the other IPv6 destination'
    Assert-Connect $free $otherV6 'the app without a rule reaches the other IPv6 destination'
  }
  Test-Activity $status

  $processId = (Get-CimInstance Win32_Service -Filter "Name='$serviceName'").ProcessId
  Assert-Check 'SCM reports a running service process' ($processId -gt 0)
  Stop-Process -Id $processId -Force
  (Get-Service -Name $serviceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
  & $firewall status --json 2>&1 | Out-Null
  Assert-Check 'the client reports that the service cannot be contacted' ($LASTEXITCODE -ne 0)
  Assert-Block $blocked $allowedV4 'the blocked app stays blocked with the service process dead'
  Assert-Block $limited $otherV4 'the limited app stays blocked from the other site with the service process dead'
  Assert-Connect $limited $allowedV4 'the explicit IPv4 CIDR stays open with the service process dead'
  Assert-Block $dnsLimited $allowedV4 'the DNS-only grant disappears with the service process dead'
  $surviving = @(Select-Filters (Read-Wfp))
  $missing = @($persistent | Where-Object { $_.filterKey -notin $surviving.filterKey })
  Assert-Check 'only persistent WFP filters survive the service crash' (
    $surviving.Count -eq $persistent.Count -and $missing.Count -eq 0
  )

  Start-Service -Name $serviceName
  $status = Invoke-Firewall status --json | ConvertFrom-Json
  Assert-Check 'the restarted service still enforces the saved rules' ($status.enforcing -eq $true -and $status.apps -eq 3)
  $status = Set-Policy off
  Assert-Check 'off disables enforcement' ($status.on -eq $false -and $status.enforcing -eq $false)
  Assert-Connect $blocked $allowedV4 'the previously blocked app connects while enforcement is off'
  Assert-Check 'off removes the active filters' (@(Select-Filters (Read-Wfp)).Count -eq 0)
  Set-Policy on | Out-Null
  Assert-Block $blocked $allowedV4 'turning enforcement on reinstates the block'

  Stop-Service -Name $serviceName
  Invoke-Firewall cleanup | Out-Null
  $removed = Read-Wfp
  Assert-Removed $removed
  $remainingWindows = @(Read-WindowsFilters $removed)
  Assert-Check 'Windows Firewall persistent filters remain after Palladium cleanup' (@($windowsFilters | Where-Object {
    $_ -notin $remainingWindows
  }).Count -eq 0)
  Assert-Connect $blocked $allowedV4 'the previously blocked app connects after cleanup'
  Assert-Connect $limited $otherV4 'the previously limited app reaches the other site after cleanup'
  if ($hasIpv6) {
    Assert-Connect $blocked $allowedV6 'the previously blocked app reaches IPv6 after cleanup'
    Assert-Connect $limited $otherV6 'the previously limited app reaches the other IPv6 site after cleanup'
  }
} finally {
  try {
    if ($registered) {
      Stop-Service -Name $serviceName
      Invoke-Firewall cleanup | Out-Null
      & sc.exe delete $serviceName | Out-Null
      Assert-Check 'the temporary service registration was removed' ($LASTEXITCODE -eq 0)
      if (Test-Path -LiteralPath $statePath) { Remove-Item -LiteralPath $statePath -Recurse -Force }
    }
  } finally {
    Remove-Item -LiteralPath $scratch.FullName -Recurse -Force
  }
}
