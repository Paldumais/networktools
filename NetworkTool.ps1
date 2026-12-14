<#
.SYNOPSIS
    Professional Network Analysis and Reset Tool
.DESCRIPTION
    Enterprise-grade network troubleshooting tool with comprehensive diagnostics,
    security validation, and robust error handling.
.PARAMETER LogPath
    Custom path for log files (default: Documents\NetworkTool)
.PARAMETER Mode
    Operation mode: Info, Diagnostic, Reset, SpeedTest, Full
.PARAMETER Silent
    Run without user interaction
.PARAMETER NoRestart
    Skip restart prompts
.PARAMETER ConfigFile
    Path to a JSON configuration file
.PARAMETER Force
    Explicitly authorize a reset without the interactive confirmation.
.PARAMETER Report
    Save an offline HTML report alongside the log.
.EXAMPLE
    .\NetworkTool.ps1 -Mode Info
    .\NetworkTool.ps1 -Mode Full -Silent
    .\NetworkTool.ps1 -Mode Reset -LogPath "C:\Logs"
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$false)]
    [ValidateNotNullOrEmpty()]
    [string]$LogPath = "$env:USERPROFILE\Documents\NetworkTool",

    [Parameter(Mandatory=$false)]
    [ValidateSet("Info", "Diagnostic", "Reset", "SpeedTest", "Full", "Menu")]
    [string]$Mode = "Menu",

    [Parameter(Mandatory=$false)]
    [switch]$Silent,

    [Parameter(Mandatory=$false)]

    [switch]$Force,
    [switch]$Report,
    [switch]$NoRestart,

    [Parameter(Mandatory=$false)]
    [ValidateScript({Test-Path -LiteralPath $_ -PathType Leaf})]
    [string]$ConfigFile
)

#Requires -Version 5.1

# Security and stability settings
Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"
# Session configuration
$script:Config = @{
    Version = "2.1.0"
    MaxLogSize = 10MB
    MaxLogFiles = 5
    TimeoutSeconds = 30
    RetryAttempts = 3
    SpeedTestUrls = @(
        "https://speed.cloudflare.com/__down?bytes=1000000",
        "https://speed.cloudflare.com/__down?bytes=10000000"
    )
    PingTargets = @("8.8.8.8", "1.1.1.1", "208.67.222.222", "9.9.9.9")
    RequiredServices = @("Dhcp", "Dnscache", "Winmgmt", "Netman", "NlaSvc")
}


$script:LogFile = $null

function Get-SettingNumber($Value, $Minimum, $Maximum) {
    if ($Value -notmatch '^[0-9]+$' -or [int]$Value -lt $Minimum -or [int]$Value -gt $Maximum) {
        throw "Expected an integer from $Minimum to $Maximum."
    }
    return [int]$Value
}

function Import-ToolConfig {
    param([string]$Path)
    $settings = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    if ($settings -isnot [pscustomobject]) { throw 'Expected a JSON object.' }
    foreach ($property in $settings.PSObject.Properties) {
        $key = $property.Name
        $value = $property.Value
        switch ($key) {
            'TimeoutSeconds' { $Config.TimeoutSeconds = Get-SettingNumber $value 1 300 }
            'RetryAttempts'  { $Config.RetryAttempts = Get-SettingNumber $value 1 10 }
            'MaxLogFiles'    { $Config.MaxLogFiles = Get-SettingNumber $value 1 1000 }
            'MaxLogSize'     { $Config.MaxLogSize = Get-SettingNumber $value 1024 1073741824 }
            default {
                if ($key -notin 'PingTargets','SpeedTestUrls','RequiredServices') { throw "Unknown setting $key" }
                if ($value -isnot [array]) { throw "Expected an array for $key" }
                foreach ($item in $value) {
                    if ($item -isnot [string] -or [string]::IsNullOrWhiteSpace($item)) { throw "Invalid $key entry" }
                    if ($key -eq 'SpeedTestUrls' -and $item -notmatch '^https://') { throw 'Downloads require HTTPS.' }
                    if ($key -eq 'RequiredServices' -and $item -notmatch '^[a-z0-9_.-]+$') { throw 'Expected a service name.' }
                }
                $Config[$key] = $value
            }
        }
    }
}

# Initialize secure logging
function Initialize-Logging {
    param([string]$LogDirectory)

    $ErrorActionPreference = 'Stop'
    try {
        # Create log directory with proper permissions
        if (-not (Test-Path -LiteralPath $LogDirectory)) {
            $null = New-Item -Path $LogDirectory -ItemType Directory -Force

            # Set secure permissions (owner full control only)
            $acl = Get-Acl -LiteralPath $LogDirectory
            $acl.SetAccessRuleProtection($true, $false)
            $accessRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                [System.Security.Principal.WindowsIdentity]::GetCurrent().Name,
                "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow"
            )
            $acl.SetAccessRule($accessRule)
            Set-Acl -LiteralPath $LogDirectory -AclObject $acl
        }

        # Clean old logs
        Get-ChildItem -File -LiteralPath $LogDirectory -Filter "NetworkTool_*.log" |
            Sort-Object LastWriteTime -Descending |
            Select-Object -Skip ($script:Config.MaxLogFiles - 1) |
            Remove-Item -Force -ErrorAction SilentlyContinue

        # Create new log file
        $timestamp = Get-Date -Format "yyyy-MM-dd_HH-mm-ss_fffffff"
        $logFile = Join-Path $LogDirectory "NetworkTool_$timestamp.log"

        # Initialize log with header
        $header = @"
================================================================================
Network Analysis and Reset Tool v$($script:Config.Version)
Started: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
User: $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)
Computer: $env:COMPUTERNAME
PowerShell: $($PSVersionTable.PSVersion)
OS: $((Get-CimInstance Win32_OperatingSystem).Caption)
================================================================================

"@
        $header | Out-File -LiteralPath $logFile -Encoding UTF8
        return $logFile

    } catch {
        # Fallback to temp directory
        $tempLog = Join-Path $env:TEMP "NetworkTool_$(Get-Date -Format 'yyyy-MM-dd_HH-mm-ss').log"
        "Network Tool Log - Fallback location" | Out-File -LiteralPath $tempLog -Encoding UTF8
        return $tempLog
    }
}

# Secure logging function
function Write-SecureLog {
    param(
        [Parameter(Mandatory=$true)]
        [string]$Message,

        [Parameter(Mandatory=$false)]
        [ValidateSet("INFO", "SUCCESS", "WARNING", "ERROR", "DEBUG", "HEADER")]
        [string]$Level = "INFO",

        [Parameter(Mandatory=$false)]
        [switch]$NoConsole
    )

    try {
        $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss.fff"
        $logEntry = "[$timestamp] [$Level] $Message"

        # Console output with colors
        if (-not $NoConsole -and -not $Silent) {
            $color = switch ($Level) {
                "ERROR"   { "Red" }
                "WARNING" { "Yellow" }
                "SUCCESS" { "Green" }
                "INFO"    { "Cyan" }
                "DEBUG"   { "Gray" }
                "HEADER"  { "Magenta" }
                default   { "White" }
            }
            Write-Host $logEntry -ForegroundColor $color
        }

        # File output with size management
        if ($script:LogFile) {
            Add-Content -LiteralPath $script:LogFile -Value $logEntry -Encoding UTF8 -ErrorAction SilentlyContinue

            # Rotate log if too large
            if ((Get-Item -LiteralPath $script:LogFile -ErrorAction SilentlyContinue).Length -gt $script:Config.MaxLogSize) {
                $rotatedLog = $script:LogFile -replace '\.log$', "_rotated_$(Get-Date -Format 'HHmmss').log"
                Move-Item -LiteralPath $script:LogFile -Destination $rotatedLog -ErrorAction SilentlyContinue
                "Log rotated to: $rotatedLog" | Out-File -LiteralPath $script:LogFile -Encoding UTF8
            }
        }

    } catch {
        if (-not $NoConsole -and -not $Silent) {
            Write-Host "Logging error: $($_.Exception.Message)" -ForegroundColor Red
        }
    }
}

# Security validation functions
function Test-ExecutionSecurity {
    Write-SecureLog "Performing security validation..." "INFO"

    $securityIssues = @()

    # Check execution policy
    $executionPolicy = Get-ExecutionPolicy
    if ($executionPolicy -eq "Restricted") {
        $securityIssues += "Execution policy is Restricted"
    }
    Write-SecureLog "Execution Policy: $executionPolicy" "INFO"

    $scriptPath = $PSCommandPath
    if ($scriptPath -and $scriptPath.StartsWith("\\")) {
        $securityIssues += "Script is running from network location"
    }
    Write-SecureLog "PowerShell Version: $($PSVersionTable.PSVersion)" "INFO"

    # Check user context
    $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = ([Security.Principal.WindowsPrincipal] $currentUser).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")
    Write-SecureLog "Administrator Rights: $isAdmin" "INFO"
    Write-SecureLog "Current User: $($currentUser.Name)" "INFO"

    if ($securityIssues.Count -gt 0) {
        Write-SecureLog "Security issues detected:" "WARNING"
        foreach ($issue in $securityIssues) {
            Write-SecureLog "  - $issue" "WARNING"
        }
    } else {
        Write-SecureLog "Security validation passed" "SUCCESS"
    }

    return @{
        IsAdmin = $isAdmin
        Issues = $securityIssues
        Safe = $securityIssues.Count -eq 0
    }
}

# Robust network information gathering
function Get-NetworkInformation {
    Write-SecureLog "`n=== NETWORK INFORMATION ANALYSIS ===" "HEADER"

    $networkInfo = @{
        Adapters = @()
        Connectivity = @{}
        DNS = @{}
        Routes = @()
        Services = @{}
        Statistics = @{}
    }

    try {
        # Get network adapters with retry logic
        $adapters = @(Invoke-WithRetry -ScriptBlock {
            if (Get-Command Get-NetAdapter -ErrorAction SilentlyContinue) {
                Get-NetAdapter -ErrorAction Stop | Sort-Object Name
            } else {
                Get-WmiObject Win32_NetworkAdapter | Where-Object {$_.NetConnectionStatus -ne $null}
            }
        } -MaxRetries $script:Config.RetryAttempts)

        Write-SecureLog "Found $($adapters.Count) network adapters" "INFO"

        foreach ($adapter in $adapters) {
            $adapterInfo = @{
                Name = $adapter.Name
                Status = $adapter.Status
                MAC = $adapter.MacAddress
                Speed = $adapter.LinkSpeed
                Type = $adapter.InterfaceDescription
                IPv4 = @()
                IPv6 = @()
                Gateway = $null
                DNS = @()
            }

            try {
                if ($adapter.Status -eq "Up") {
                    # Get IP configuration
                    if (Get-Command Get-NetIPConfiguration -ErrorAction SilentlyContinue) {
                        $ipConfig = Get-NetIPConfiguration -InterfaceIndex $adapter.InterfaceIndex -ErrorAction Stop
                        if ($ipConfig) {
                            $adapterInfo.IPv4 = @($ipConfig.IPv4Address | Where-Object { $_ } | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
                            $adapterInfo.IPv6 = @($ipConfig.IPv6Address | Where-Object { $_ } | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
                            $adapterInfo.Gateway = @($ipConfig.IPv4DefaultGateway | Where-Object { $_ } | ForEach-Object { $_.NextHop })
                            $adapterInfo.DNS = @($ipConfig.DNSServer | Where-Object { $_ } | ForEach-Object { $_.ServerAddresses })
                    } else {
                        # Fallback to WMI
                        $wmiConfig = Get-WmiObject Win32_NetworkAdapterConfiguration | Where-Object {$_.Index -eq $adapter.Index}
                        if ($wmiConfig -and $wmiConfig.IPAddress) {
                            $adapterInfo.IPv4 = $wmiConfig.IPAddress | Where-Object {$_ -match '^\d+\.\d+\.\d+\.\d+$'}
                            $adapterInfo.Gateway = $wmiConfig.DefaultIPGateway | Select-Object -First 1
                            $adapterInfo.DNS = $wmiConfig.DNSServerSearchOrder
                        }
                    }
                }
            } catch {
                Write-SecureLog "Error getting configuration for adapter $($adapter.Name): $($_.Exception.Message)" "WARNING"
            }

            $networkInfo.Adapters += $adapterInfo

            # Display adapter information
            $statusIcon = "[$($adapter.Status)]"
            Write-SecureLog "$statusIcon $($adapterInfo.Name)" "INFO"
            Write-SecureLog "  Type: $($adapterInfo.Type)" "INFO"
            Write-SecureLog "  MAC: $($adapterInfo.MAC)" "INFO"
            if ($adapterInfo.Speed) { Write-SecureLog "  Speed: $($adapterInfo.Speed)" "INFO" }
            if ($adapterInfo.IPv4) { Write-SecureLog "  IPv4: $($adapterInfo.IPv4 -join ', ')" "INFO" }
            if ($adapterInfo.IPv6) { Write-SecureLog "  IPv6: $($adapterInfo.IPv6 -join ', ')" }
            if ($adapterInfo.Gateway) { Write-SecureLog "  Gateway: $($adapterInfo.Gateway)" "INFO" }
            if ($adapterInfo.DNS) { Write-SecureLog "  DNS: $($adapterInfo.DNS -join ', ')" "INFO" }
        }

    } catch {
        Write-SecureLog "Error gathering network adapter information: $($_.Exception.Message)" "ERROR"
    }

    # Test connectivity
    Write-SecureLog "`n--- CONNECTIVITY ANALYSIS ---" "HEADER"
    foreach ($target in $script:Config.PingTargets) {
        try {
            $connectivity = Test-Connection -ComputerName $target -Count 2 -Quiet -ErrorAction Stop
            $networkInfo.Connectivity[$target] = $connectivity
            $status = if ($connectivity) { "SUCCESS" } else { "ERROR" }
            Write-SecureLog "Connectivity to $target`: $connectivity" $status
        } catch {
            $networkInfo.Connectivity[$target] = $false
            Write-SecureLog "Connectivity to $target`: Failed ($($_.Exception.Message))" "ERROR"
        }
    }

    # DNS Resolution Test
    Write-SecureLog "`n--- DNS RESOLUTION TEST ---" "HEADER"
    $dnsTargets = @("google.com", "microsoft.com", "github.com")
    foreach ($target in $dnsTargets) {
        try {
            $resolved = Resolve-DnsName $target -ErrorAction Stop
            $networkInfo.DNS[$target] = $true
            Write-SecureLog "DNS resolution for $target`: SUCCESS" "SUCCESS"
        } catch {
            $networkInfo.DNS[$target] = $false
            Write-SecureLog "DNS resolution for $target`: FAILED" "ERROR"
        }
    }

    return $networkInfo
}

# Network speed testing with multiple methods
function Measure-Download {
    param([uri]$Url)
    Add-Type -AssemblyName System.Net.Http -ErrorAction Stop
    $handler = [System.Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $client = [System.Net.Http.HttpClient]::new($handler)
    $response = $null
    try {
        $client.Timeout = [timespan]::FromSeconds($Config.TimeoutSeconds)
        $client.MaxResponseContentBufferSize = 32MB
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $response = $client.GetAsync($Url).GetAwaiter().GetResult()
        $timer.Stop()
        $null = $response.EnsureSuccessStatusCode()
        if ([string]$response.Content.Headers.ContentType -match 'text/html') { throw 'Unexpected HTML (possible sign-in portal).' }
        $bytes = $response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult().Length
        if (!$bytes) { throw 'Empty download.' }
        if ($Url.Host -eq 'speed.cloudflare.com' -and $Url.Query -match '^\?bytes=(\d+)$' -and $bytes -ne [long]$Matches[1]) {
            throw 'Unexpected download size.'
        }
        return [pscustomobject]@{
            Server = $Url.Host
            Bytes = $bytes
            SpeedMbps = [math]::Round($bytes * 8 / 1000000 / $timer.Elapsed.TotalSeconds, 2)
        }
    } finally {
        if ($response) { $response.Dispose() }
        $client.Dispose()
    }
}

function Get-LatencySummary {
    param([long[]]$Replies, [int]$Sent)
    if (!$Replies.Count) { return [pscustomobject]@{ PacketLoss = 100; Average = $null; Minimum = $null; Maximum = $null } }
    $stats = $Replies | Measure-Object -Average -Minimum -Maximum
    [pscustomobject]@{
        PacketLoss = 100 * ($Sent - $Replies.Count) / $Sent
        Average = [math]::Round($stats.Average, 1)
        Minimum = $stats.Minimum
        Maximum = $stats.Maximum
    }
}

function Test-NetworkSpeed {
    Write-SecureLog "Download samples (includes connection setup)" HEADER
    $samples = @(foreach ($url in $Config.SpeedTestUrls) {
        try {
            $sample = Measure-Download $url
            Write-SecureLog "$($sample.Server) | $($sample.Bytes) bytes | $($sample.SpeedMbps) Mbps" SUCCESS
            $sample
        } catch {
            Write-SecureLog "Download failed. $($_.Exception.Message)" WARNING
        }
    })
    if ($samples.Count) {
        $mean = ($samples | Measure-Object SpeedMbps -Average).Average
        Write-SecureLog "Average download speed ($($samples.Count) samples)  $([math]::Round($mean, 2)) Mbps" SUCCESS
    } elseif ($Config.SpeedTestUrls.Count) {
        Write-SecureLog 'No valid download samples.' ERROR
    }

    Write-SecureLog "Latency and packet loss" HEADER
    $ping = [System.Net.NetworkInformation.Ping]::new()
    try {
        foreach ($target in $Config.PingTargets) {
            $replies = @(for ($i = 0; $i -lt 4; $i++) {
                try {
                    $reply = $ping.Send([string]$target, 2000)
                    if ($reply.Status -eq 'Success') { $reply.RoundtripTime }
                } catch {
                    Write-SecureLog "Ping to $target failed. $($_.Exception.Message)" WARNING
                }
            })
            $summary = Get-LatencySummary -Replies $replies -Sent 4
            if ($replies.Count) {
                $level = if ($summary.PacketLoss) { 'WARNING' } else { 'SUCCESS' }
                Write-SecureLog "$target | avg $($summary.Average) ms | min $($summary.Minimum) ms | max $($summary.Maximum) ms | loss $($summary.PacketLoss)%" $level
            } else {
                Write-SecureLog "$target | 100% loss. ICMP may be filtered." WARNING
            }
        }
    } finally {
        $ping.Dispose()
    }
}

# Comprehensive network diagnostics
function Start-NetworkDiagnostics {
    Write-SecureLog "`n=== COMPREHENSIVE NETWORK DIAGNOSTICS ===" "HEADER"

    $diagnostics = @{
        Timestamp = Get-Date
        SystemInfo = @{}
        NetworkStack = @{}
        Services = @{}
        Firewall = @{}
        Performance = @{}
        Issues = @()
        Recommendations = @()
    }

    # System information
    try {
        $os = Get-CimInstance Win32_OperatingSystem
        $computer = Get-CimInstance Win32_ComputerSystem

        $diagnostics.SystemInfo = @{
            OS = $os.Caption
            Version = $os.Version
            Architecture = $os.OSArchitecture
            TotalMemoryGB = [math]::Round($computer.TotalPhysicalMemory / 1GB, 2)
            Uptime = (Get-Date) - $os.LastBootUpTime
        }

        Write-SecureLog "System: $($diagnostics.SystemInfo.OS) $($diagnostics.SystemInfo.Architecture)" "INFO"
        Write-SecureLog "Uptime: $($diagnostics.SystemInfo.Uptime.Days) days, $($diagnostics.SystemInfo.Uptime.Hours) hours" "INFO"

    } catch {
        Write-SecureLog "Error gathering system information: $($_.Exception.Message)" "WARNING"
    }

    # Network services status
    Write-SecureLog "`n--- NETWORK SERVICES STATUS ---" "HEADER"
    foreach ($serviceName in $script:Config.RequiredServices) {
        try {
            $service = Get-Service -Name $serviceName -ErrorAction Stop
            $diagnostics.Services[$serviceName] = @{
                Status = $service.Status
                StartType = $service.StartType
                DisplayName = $service.DisplayName
            }

            $status = if ($service.Status -eq "Running") { "SUCCESS" } else { "WARNING" }
            Write-SecureLog "$($service.DisplayName): $($service.Status)" $status

            if ($service.Status -ne "Running") {
                $diagnostics.Issues += "Service '$($service.DisplayName)' is not running"
                $diagnostics.Recommendations += "Consider starting the '$($service.DisplayName)' service"
            }

        } catch {
            Write-SecureLog "Service $serviceName`: Not found or inaccessible" "ERROR"
            $diagnostics.Issues += "Service '$serviceName' is not available"
        }
    }

    # Windows Firewall status
    Write-SecureLog "`n--- FIREWALL STATUS ---" "HEADER"
    try {
        if (Get-Command Get-NetFirewallProfile -ErrorAction SilentlyContinue) {
            $firewallProfiles = Get-NetFirewallProfile
            foreach ($profile in $firewallProfiles) {
                $diagnostics.Firewall[$profile.Name] = @{
                    Enabled = $profile.Enabled
                    DefaultInboundAction = $profile.DefaultInboundAction
                    DefaultOutboundAction = $profile.DefaultOutboundAction
                }
                Write-SecureLog "$($profile.Name) Profile: Enabled=$($profile.Enabled), Inbound=$($profile.DefaultInboundAction), Outbound=$($profile.DefaultOutboundAction)" "INFO"
            }
        } else {
            # Fallback for older systems
            $firewall = netsh advfirewall show allprofiles state
            Write-SecureLog "Firewall status (legacy): $($firewall -join ' ')" "INFO"
        }
    } catch {
        Write-SecureLog "Error checking firewall status: $($_.Exception.Message)" "WARNING"
    }

    # Network performance counters
    Write-SecureLog "`n--- NETWORK PERFORMANCE ---" "HEADER"
    try {
        if (Get-Command Get-NetAdapterStatistics -ErrorAction SilentlyContinue) {
            $active = @(Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object { $_.Name })
            $stats = Get-NetAdapterStatistics | Where-Object { $_.Name -in $active }
            foreach ($stat in $stats) {
                $diagnostics.Performance[$stat.Name] = @{
                    SentBytesMB = [math]::Round($stat.SentBytes / 1MB, 2)
                    ReceivedBytesMB = [math]::Round($stat.ReceivedBytes / 1MB, 2)
                    PacketsSent = ($stat.SentUnicastPackets + $stat.SentMulticastPackets + $stat.SentBroadcastPackets)
                    PacketsReceived = ($stat.ReceivedUnicastPackets + $stat.ReceivedMulticastPackets + $stat.ReceivedBroadcastPackets)
                    OutboundPacketErrors = $stat.OutboundPacketErrors
                    ReceivedPacketErrors = $stat.ReceivedPacketErrors
                }

                Write-SecureLog "$($stat.Name) Statistics:" "INFO"
                Write-SecureLog "  Data Sent: $([math]::Round($stat.SentBytes / 1MB, 2)) MB" "INFO"
                Write-SecureLog "  Data Received: $([math]::Round($stat.ReceivedBytes / 1MB, 2)) MB" "INFO"
                Write-SecureLog "  Packets Sent: $(($stat.SentUnicastPackets + $stat.SentMulticastPackets + $stat.SentBroadcastPackets))" "INFO"
                Write-SecureLog "  Packets Received: $(($stat.ReceivedUnicastPackets + $stat.ReceivedMulticastPackets + $stat.ReceivedBroadcastPackets))" "INFO"

                if ($stat.OutboundPacketErrors -gt 0 -or $stat.ReceivedPacketErrors -gt 0) {
                    Write-SecureLog "  Errors: Out=$($stat.OutboundPacketErrors), In=$($stat.ReceivedPacketErrors)" "WARNING"
                    $diagnostics.Issues += "Network errors detected on adapter '$($stat.Name)'"
                }
            }
        }
    } catch {
        Write-SecureLog "Error gathering network statistics: $($_.Exception.Message)" "WARNING"
    }

    # Generate recommendations
    if ($diagnostics.Issues.Count -eq 0) {
        Write-SecureLog "`nDiagnostics completed: No issues detected" "SUCCESS"
    } else {
        Write-SecureLog "`nDiagnostics completed: $($diagnostics.Issues.Count) issues found" "WARNING"
        Write-SecureLog "Issues detected:" "WARNING"
        foreach ($issue in $diagnostics.Issues) {
            Write-SecureLog "  - $issue" "WARNING"
        }

        if ($diagnostics.Recommendations.Count -gt 0) {
            Write-SecureLog "Recommendations:" "INFO"
            foreach ($recommendation in $diagnostics.Recommendations) {
                Write-SecureLog "  - $recommendation" "INFO"
            }
        }
    }

    return $diagnostics
}

# Secure network reset operations
function Start-NetworkReset {

    Write-SecureLog "`n=== NETWORK RESET OPERATIONS ===" "HEADER"

    # Verify admin rights
    $security = Test-ExecutionSecurity
    if (-not $security.IsAdmin) {
        Write-SecureLog "Administrator privileges required for network reset operations" "ERROR"
        return $false
    }

    if (-not $Force) {
        Write-Host "`nWARNING: This will reset your network configuration!" -ForegroundColor Red
        Write-Host "The following operations will be performed:" -ForegroundColor Yellow
        Write-Host "- Flush DNS cache" -ForegroundColor White
        Write-Host "- Release and renew IP configuration" -ForegroundColor White
        Write-Host "- Reset Winsock catalog" -ForegroundColor White
        Write-Host "- Reset TCP/IP stack" -ForegroundColor White
        Write-Host "- Clear ARP and NetBIOS caches" -ForegroundColor White
        Write-Host "- Reset IPv6 and the WinHTTP proxy. Remote sessions may disconnect." -ForegroundColor White

        $confirm = Read-Host "`nDo you want to continue? (yes/no)"
        if ($confirm -ne "yes") {
            Write-SecureLog "Network reset cancelled by user" "INFO"
            return $false
        }
    }

    $resetOperations = @(
        @{Name="DNS Cache Flush"; Command="ipconfig /flushdns"; Critical=$false; RequiresRestart=$false},
        @{Name="IP Configuration Release"; Command="ipconfig /release"; Critical=$false; RequiresRestart=$false},
        @{Name="IP Configuration Renew"; Command="ipconfig /renew"; Critical=$false; RequiresRestart=$false},
        @{Name="ARP Cache Clear"; Command="arp -d *"; Critical=$false; RequiresRestart=$false},
        @{Name="NetBIOS Cache Reset"; Command="nbtstat -R"; Critical=$false; RequiresRestart=$false},
        @{Name="NetBIOS Names Refresh"; Command="nbtstat -RR"; Critical=$false; RequiresRestart=$false},
        @{Name="Winsock Catalog Reset"; Command="netsh winsock reset"; Critical=$true; RequiresRestart=$true},
        @{Name="TCP/IP Stack Reset"; Command="netsh int ip reset"; Critical=$true; RequiresRestart=$true},
        @{Name="IPv6 Stack Reset"; Command="netsh int ipv6 reset"; Critical=$true; RequiresRestart=$true},
        @{Name="HTTP Proxy Reset"; Command="netsh winhttp reset proxy"; Critical=$false; RequiresRestart=$false}
    )

    $results = @{
        Successful = 0
        Failed = 0
        Total = $resetOperations.Count
        RequiresRestart = $false
        Operations = @()
    }

    foreach ($operation in $resetOperations) {
        $operationResult = @{
            Name = $operation.Name
            Success = $false
            Output = ""
            Error = ""
            Duration = 0
        }

        try {
            Write-SecureLog "Executing: $($operation.Name)..." "INFO"
            $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

            $output = & "$env:SystemRoot\System32\cmd.exe" /d /c $operation.Command 2>&1
            $stopwatch.Stop()

            $operationResult.Duration = $stopwatch.ElapsedMilliseconds
            $operationResult.Output = $output -join "`n"

            if ($LASTEXITCODE -eq 0) {
                $operationResult.Success = $true
                $results.Successful++
                Write-SecureLog "$($operation.Name) completed successfully ($($operationResult.Duration)ms)" "SUCCESS"

                if ($operation.RequiresRestart) {
                    $results.RequiresRestart = $true
                }
            } else {
                $results.Failed++
                $operationResult.Error = "Exit code: $LASTEXITCODE"
                Write-SecureLog "$($operation.Name) completed with warnings (Exit code: $LASTEXITCODE)" "WARNING"
            }

        } catch {
            $results.Failed++
            $operationResult.Error = $_.Exception.Message
            Write-SecureLog "$($operation.Name) failed: $($_.Exception.Message)" "ERROR"
        }

        $results.Operations += $operationResult
        Start-Sleep -Milliseconds 500
    }


    # Summary
    Write-SecureLog "`n--- RESET SUMMARY ---" "HEADER"
    Write-SecureLog "Operations completed: $($results.Successful)/$($results.Total)" "INFO"
    Write-SecureLog "Failed operations: $($results.Failed)" $(if($results.Failed -gt 0){"WARNING"}else{"INFO"})
    Write-SecureLog "Restart required: $($results.RequiresRestart)" "INFO"

    if ($results.RequiresRestart -and -not $NoRestart -and -not $Silent) {
        Write-Host "`nA system restart is required for all changes to take effect." -ForegroundColor Cyan
        $restart = Read-Host "Would you like to restart now? (yes/no)"
        if ($restart -eq "yes") {
            Write-SecureLog "Initiating system restart..." "INFO"
            Restart-Computer
        } else {
            Write-SecureLog "Please restart your computer manually to complete the network reset" "WARNING"
        }
    }

    return $results
}

# Utility function for retry logic
function Invoke-WithRetry {
    param(
        [ScriptBlock]$ScriptBlock,
        [int]$MaxRetries = 3,
        [int]$DelaySeconds = 1
    )

    $attempt = 1
    do {
        try {
            return & $ScriptBlock
        } catch {
            if ($attempt -eq $MaxRetries) {
                throw
            }
            Write-SecureLog "Attempt $attempt failed, retrying in $DelaySeconds seconds..." "WARNING"
            Start-Sleep -Seconds $DelaySeconds
            $attempt++
        }
    } while ($attempt -le $MaxRetries)
}

# Interactive menu system
function Show-InteractiveMenu {
    do {
        Clear-Host

        Write-Host "  NETWORKTOOLS   /   v$($Config.Version)" -ForegroundColor Cyan
        Write-Host "  ------------------------------------------------" -ForegroundColor DarkGray
        Write-Host "  CHECK" -ForegroundColor Cyan
        Write-Host "  1   Adapters, DNS and connectivity"
        Write-Host "  2   Download speed, latency and loss"
        Write-Host "  3   System, services, firewall and counters"
        Write-Host "  5   Run all checks"
        Write-Host "  REPAIR" -ForegroundColor Yellow
        Write-Host "  4   Network reset (admin, disconnects sessions)" -ForegroundColor Yellow
        Write-Host "  SESSION" -ForegroundColor Cyan
        Write-Host "  6   Open log       7   Save HTML       8   Quit"
        Write-Host "  $LogFile" -ForegroundColor DarkGray
        Write-Host "  Administrator  $($securityCheck.IsAdmin)"
        $choice = Read-Host "Select an option (1-8)"

        switch ($choice) {
            "1" {
                Clear-Host
                Get-NetworkInformation | Out-Null
                Pause
            }
            "2" {
                Clear-Host
                Test-NetworkSpeed | Out-Null
                Pause
            }
            "3" {
                Clear-Host
                Start-NetworkDiagnostics | Out-Null
                Pause
            }
            "4" {
                Clear-Host
                Start-NetworkReset | Out-Null
                Pause
            }
            "5" {
                Clear-Host
                Write-SecureLog "Starting full network analysis..." "HEADER"
                Get-NetworkInformation | Out-Null
                Test-NetworkSpeed | Out-Null
                Start-NetworkDiagnostics | Out-Null
                Write-SecureLog "Full analysis completed" "SUCCESS"
                Pause
            }
            "6" {
                if (Test-Path -LiteralPath $script:LogFile) {
                    notepad.exe $script:LogFile
                } else {
                    Write-Host "Log file not found: $script:LogFile" -ForegroundColor Red
                    Pause
                }
            }
            "7" {
                Export-Report
                Pause
            }
            "8" {
                Write-SecureLog "Exiting Network Tool..." "INFO"
                break
            }
            default {
                Write-Host "Invalid option. Please select 1-8." -ForegroundColor Red
                Start-Sleep -Seconds 2
            }
        }

    } while ($choice -ne "8")
}

function Export-Report {
    $path = [IO.Path]::ChangeExtension($LogFile, 'html')
    $log = Get-Content -LiteralPath $LogFile -Raw -Encoding UTF8 -ErrorAction Stop
    $safeLog = [Net.WebUtility]::HtmlEncode($log)
    $computer = [Net.WebUtility]::HtmlEncode($env:COMPUTERNAME)
    $warnings = [regex]::Matches($log, '(?m)^\[[^\]]+\] \[WARNING\]').Count
    $errors = [regex]::Matches($log, '(?m)^\[[^\]]+\] \[ERROR\]').Count
    $html = @"
<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>NetworkTools | $computer</title>
<style>
body{margin:auto;max-width:70rem;padding:4vw;background:#0b1727;color:#edf5ff;font:16px/1.55 system-ui}
header{color:#67e8cc;font-weight:700;letter-spacing:.12em}
h1{margin:.4em 0;overflow-wrap:anywhere}
strong{display:inline-block;padding:.4em 1em;margin:0 .5em .5em 0;border:1px solid;border-radius:8px;color:#ffd180}
strong+strong{color:#ffaaa4}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#13273c;padding:1.3em;border-radius:12px;font:14px/1.65 Consolas,monospace}
@media print{body,pre,strong,strong+strong,header{background:white;color:black}pre{padding:0;font-size:10pt}}
</style></head><body>
<header>NETWORKTOOLS / $($Config.Version)</header>
<h1>$computer</h1>
<p>Session snapshot &middot; $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')</p>
<strong>$warnings warning entries</strong><strong>$errors error entries</strong>
<h2>Session log</h2><pre>$safeLog</pre></body></html>
"@
    Set-Content -LiteralPath $path -Value $html -Encoding UTF8 -ErrorAction Stop
    Write-SecureLog "Report saved to $path" SUCCESS
}

function Pause {
    if (!$Silent) { $null = Read-Host 'Press Enter to return to the menu' }
}

function Assert-Options {
    if ($Silent -and $Mode -eq 'Menu') { throw 'Use -Silent with an explicit non-menu mode.' }
    if ($Force -and $Mode -ne 'Reset') { throw '-Force only applies to -Mode Reset.' }
    if ($Mode -eq 'Reset' -and $Silent -and !$Force) { throw 'Unattended reset requires -Force.' }
}

try {
    Assert-Options
    if ($ConfigFile) { Import-ToolConfig $ConfigFile }
    $script:LogFile = Initialize-Logging -LogDirectory $LogPath
    $securityCheck = Test-ExecutionSecurity
    if (!$securityCheck.Safe -and ($Silent -or (Read-Host 'Security warning. Continue? (yes/no)') -ne 'yes')) {
        throw 'Stopped after security validation.'
    }
    $exitCode = 0
    switch ($Mode) {
        'Menu' { Show-InteractiveMenu }
        'Info' { Get-NetworkInformation | Out-Null }
        'Diagnostic' { Start-NetworkDiagnostics | Out-Null }
        'SpeedTest' { Test-NetworkSpeed }
        'Full' {
            Get-NetworkInformation | Out-Null
            Test-NetworkSpeed
            Start-NetworkDiagnostics | Out-Null
        }
        'Reset' {
            $result = Start-NetworkReset
            if (!$result -or $result.Failed) { $exitCode = 1 }
        }
    }
    Write-SecureLog "Log saved to $LogFile"
    if ($Report) { Export-Report }
    exit $exitCode
} catch {
    if ($LogFile) { Write-SecureLog $_.Exception.Message ERROR -NoConsole }
    Write-Error $_.Exception.Message
    exit 1
}
