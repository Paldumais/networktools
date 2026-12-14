# Read-only tests. Never invoke the actual reset function.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$tool = Join-Path $PSScriptRoot '..\NetworkTool.ps1'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($tool, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors -join [Environment]::NewLine) }
foreach ($node in $ast.EndBlock.Statements) {
    if ($node -is [System.Management.Automation.Language.FunctionDefinitionAst]) {
        . ([scriptblock]::Create($node.Extent.Text))
    }
}

function Assert-Rejected([scriptblock]$Action) {
    try { & $Action } catch { return }
    throw "Expected rejection of $Action"
}

$Silent = $true
$Force = $false
$Mode = 'Menu'
Assert-Rejected { Assert-Options }
$Mode = 'Reset'
Assert-Rejected { Assert-Options }
$Force = $true
Assert-Options
$Mode = 'Full'
Assert-Rejected { Assert-Options }
$Force = $false
Assert-Options

$partial = Get-LatencySummary -Replies @(0,10,20) -Sent 4
if ($partial.PacketLoss -ne 25 -or $partial.Average -ne 10) { throw 'Partial loss' }
if ((Get-LatencySummary -Replies @() -Sent 4).PacketLoss -ne 100) { throw 'No replies' }
if ((Get-LatencySummary -Replies @(7) -Sent 1).Average -ne 7) { throw 'One reply' }

$tempDir = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
$null = New-Item -ItemType Directory -Path $tempDir
try {
    $Config = @{ Version = 'test'; MaxLogSize = 1MB }
    $file = Join-Path $tempDir 'settings.json'
    '{"TimeoutSeconds":0}' | Set-Content $file
    Assert-Rejected { Import-ToolConfig $file }
    '{"SpeedTestUrls":["http://example.org"]}' | Set-Content $file
    Assert-Rejected { Import-ToolConfig $file }
    '{"TimeoutSeconds":12,"PingTargets":[],"SpeedTestUrls":[]}' | Set-Content $file
    Import-ToolConfig $file
    if ($Config.TimeoutSeconds -ne 12) { throw 'Configuration ignored' }
    $LogFile = Join-Path $tempDir 'test.log'
    Write-SecureLog '</pre><script>alert(1)</script>' WARNING
    Export-Report
    $html = Get-Content (Join-Path $tempDir 'test.html') -Raw
    if ($html -match '<script>' -or $html -notmatch '&lt;script&gt;' -or $html -notmatch '1 warning entries') { throw 'Report escaping or counts' }

    function Get-NetAdapter {
        [pscustomobject]@{ Name='Wi-Fi'; Status='Up'; MacAddress='test'; LinkSpeed='1 Gbps'; InterfaceDescription='Mock'; InterfaceIndex=1 }
    }
    function Get-NetIPConfiguration {
        [pscustomobject]@{
            IPv4Address=$null
            IPv6Address=$null
            IPv4DefaultGateway=$null
            DNSServer=[pscustomobject]@{ ServerAddresses=@('192.0.2.1') }
        }
    }
    function Resolve-DnsName { 'mock' }
    $Config.RetryAttempts = 1
    $info = Get-NetworkInformation
    if ($info.Adapters.Count -ne 1 -or $info.Adapters[0].DNS[0] -ne '192.0.2.1') { throw 'Single adapter DNS' }

    & $tool -Mode SpeedTest -Silent -Report -ConfigFile $file -LogPath $tempDir
    if ($LASTEXITCODE -ne 0 -or !(Get-ChildItem $tempDir -Filter 'NetworkTool_*.html')) { throw 'Offline end-to-end run failed' }
} finally {
    Remove-Item -LiteralPath $tempDir -Recurse -Force
}
Write-Host 'Smoke tests passed'
