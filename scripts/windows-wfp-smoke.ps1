# WFP assertions for the elevated Windows VM tests. Each caller supplies $scratch.
$provider = '867beda0-1f11-4298-8ce7-019ede1445ae'
$sublayer = '942dfa36-e82e-4d20-a119-d1bdce79ba32'

function Assert-Check([string] $description, [bool] $passed) {
  if (-not $passed) { throw $description }
  Write-Host "Passed: $description"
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

$allowedV4 = @('-4', '--resolve', 'cloudflare-dns.com:443:1.1.1.1', 'https://cloudflare-dns.com/')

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
