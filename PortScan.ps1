<#
.SYNOPSIS
    TCP port scanner. Accepts IP or domain. Identifies service via well-known
    ports plus banner / HTTP probe. Scans any TCP port in 1-65535.

.DESCRIPTION
    Default: common ports. Use -Full or -p 1-65535 for every TCP port.
    Non-standard ports are not skipped: if a port is open, a banner is read
    and an HTTP HEAD probe is tried so custom web services still get a name.
    Windows PowerShell 5.1 / PowerShell 7.
    Authorized targets only.

.EXAMPLE
    .\PortScan.ps1 example.com
    .\PortScan.ps1 example.com -Full
    .\PortScan.ps1 10.0.0.1 -p 1-65535
    .\PortScan.ps1 10.0.0.1 -p 80,443,8000-8100,31337
    .\PortScan.ps1 example.com -StartPort 1 -EndPort 1024
    .\PortScan.ps1 10.0.0.1 -Full -Threads 250 -TimeoutMs 400
#>
[CmdletBinding(DefaultParameterSetName = 'Common')]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Target,

    [Parameter(ParameterSetName = 'Spec')]
    [Alias('p')]
    [string]$PortSpec,

    [Parameter(ParameterSetName = 'List')]
    [int[]]$Ports,

    [Parameter(ParameterSetName = 'Range')]
    [int]$StartPort = 1,

    [Parameter(ParameterSetName = 'Range')]
    [int]$EndPort = 1024,

    [Parameter(ParameterSetName = 'Common')]
    [switch]$Common,

    [Parameter(ParameterSetName = 'Full')]
    [switch]$Full,

    [int]$TimeoutMs = 800,
    [ValidateRange(1, 500)]
    [int]$Threads = 80,
    [switch]$NoBanner
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

$script:ServiceMap = @{
    21    = 'ftp'
    22    = 'ssh'
    23    = 'telnet'
    25    = 'smtp'
    53    = 'domain'
    80    = 'http'
    88    = 'kerberos'
    110   = 'pop3'
    111   = 'rpcbind'
    135   = 'msrpc'
    139   = 'netbios-ssn'
    143   = 'imap'
    389   = 'ldap'
    443   = 'https'
    445   = 'microsoft-ds'
    465   = 'smtps'
    515   = 'printer'
    548   = 'afp'
    587   = 'submission'
    631   = 'ipp'
    636   = 'ldaps'
    993   = 'imaps'
    995   = 'pop3s'
    1080  = 'socks'
    1433  = 'ms-sql-s'
    1521  = 'oracle'
    1723  = 'pptp'
    1883  = 'mqtt'
    2049  = 'nfs'
    2082  = 'cpanel'
    2083  = 'cpanel-ssl'
    2181  = 'zookeeper'
    2222  = 'ssh-alt'
    2375  = 'docker'
    2376  = 'docker-tls'
    2379  = 'etcd'
    3000  = 'http-alt'
    3306  = 'mysql'
    3389  = 'ms-wbt-server'
    4443  = 'https-alt'
    4444  = 'custom'
    5000  = 'upnp/http'
    5432  = 'postgresql'
    5555  = 'adb'
    5601  = 'kibana'
    5672  = 'amqp'
    5900  = 'vnc'
    5985  = 'wsman'
    5986  = 'wsman-https'
    6379  = 'redis'
    6443  = 'kubernetes-api'
    7001  = 'weblogic'
    8000  = 'http-alt'
    8008  = 'http'
    8009  = 'ajp13'
    8080  = 'http-proxy'
    8081  = 'http-alt'
    8443  = 'https-alt'
    8888  = 'http-alt'
    9000  = 'cslistener'
    9090  = 'prometheus'
    9200  = 'elasticsearch'
    9418  = 'git'
    9443  = 'https-alt'
    10443 = 'https-alt'
    11211 = 'memcached'
    15672 = 'rabbitmq-mgmt'
    18080 = 'http-alt'
    27017 = 'mongodb'
    31337 = 'custom'
    50000 = 'sap'
}

$script:CommonPorts = @(
    21, 22, 23, 25, 53, 80, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465,
    587, 631, 636, 993, 995, 1080, 1433, 1521, 1723, 1883, 2049, 2082, 2083,
    2181, 2222, 2375, 2376, 2379, 3000, 3268, 3306, 3389, 4443, 4444, 5000,
    5432, 5555, 5601, 5672, 5900, 5985, 5986, 6379, 6443, 7001, 8000, 8008,
    8009, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 9418, 9443, 10443, 11211,
    15672, 18080, 27017, 31337, 50000, 50070
)

function Resolve-ScanTarget {
    param([string]$Name)

    $parsed = $null
    if ([System.Net.IPAddress]::TryParse($Name, [ref]$parsed)) {
        return [pscustomobject]@{
            Host      = $Name
            Addresses = @($parsed.ToString())
            Primary   = $parsed.ToString()
        }
    }

    try {
        $raw = @([System.Net.Dns]::GetHostAddresses($Name))
    } catch {
        throw "cannot resolve ${Name}: $($_.Exception.Message)"
    }
    if ($raw.Count -eq 0) { throw "cannot resolve $Name" }

    $v4 = @($raw | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | ForEach-Object { $_.ToString() })
    $v6 = @($raw | Where-Object { $_.AddressFamily -eq 'InterNetworkV6' } | ForEach-Object { $_.ToString() })
    $ordered = @($v4 + $v6)
    $canon = $Name
    try { $canon = [System.Net.Dns]::GetHostEntry($Name).HostName } catch {}

    [pscustomobject]@{
        Host      = $canon
        Addresses = $ordered
        Primary   = $ordered[0]
    }
}

function Parse-PortSpec {
    param([string]$Spec)
    $set = New-Object 'System.Collections.Generic.SortedSet[int]'
    foreach ($part in ($Spec -split ',')) {
        $part = $part.Trim()
        if ($part -eq '') { continue }
        if ($part -match '^(\d+)\s*-\s*(\d+)$') {
            $a = [int]$Matches[1]
            $b = [int]$Matches[2]
            if ($a -gt $b) { $tmp = $a; $a = $b; $b = $tmp }
            if ($a -lt 1 -or $b -gt 65535) {
                throw "port range out of 1-65535: $part"
            }
            for ($n = $a; $n -le $b; $n++) { [void]$set.Add($n) }
        } elseif ($part -match '^\d+$') {
            $n = [int]$part
            if ($n -lt 1 -or $n -gt 65535) { throw "port out of 1-65535: $n" }
            [void]$set.Add($n)
        } else {
            throw "invalid port spec: $part"
        }
    }
    if ($set.Count -eq 0) { throw 'no ports in spec' }
    return @($set)
}

function Get-PortList {
    switch ($PSCmdlet.ParameterSetName) {
        'Spec' {
            return Parse-PortSpec -Spec $PortSpec
        }
        'List' {
            foreach ($n in $Ports) {
                if ($n -lt 1 -or $n -gt 65535) { throw "port out of 1-65535: $n" }
            }
            return @($Ports | Select-Object -Unique | Sort-Object)
        }
        'Range' {
            if ($StartPort -lt 1 -or $EndPort -gt 65535 -or $StartPort -gt $EndPort) {
                throw 'range must be 1-65535 and StartPort <= EndPort'
            }
            return $StartPort..$EndPort
        }
        'Full' {
            return 1..65535
        }
        default {
            return $script:CommonPorts
        }
    }
}

function Write-MetaLine {
    param(
        [string]$Key,
        [string]$Value,
        [ConsoleColor]$ValueColor = [ConsoleColor]::Gray
    )
    Write-Host ('  {0,-10}' -f $Key) -ForegroundColor DarkGray -NoNewline
    Write-Host $Value -ForegroundColor $ValueColor
}

function Write-KaiHTMark {
    $logo = @'
  _  __      _     _   _ _____
 | |/ /__ _ (_)   | |_| |_   _|
 | ' </ _` || |   |  _  | | |
 |_|\_\__,_||_|   |_| |_| |_|
'@
    Write-Host ""
    foreach ($line in ($logo -split "`r?`n")) {
        if ($line.Trim().Length -gt 0) {
            Write-Host $line -ForegroundColor Cyan
        }
    }
    Write-Host '         TCP PortScan' -ForegroundColor DarkGray
    Write-Host ""
}

function Infer-ServiceFromBanner {
    param([string]$Banner, [string]$Fallback)
    if ([string]::IsNullOrWhiteSpace($Banner)) { return $Fallback }
    $b = $Banner.ToLowerInvariant()
    $guess = $null
    if ($b -match '^ssh-')                            { $guess = 'ssh' }
    elseif ($b -match '(?i)filezilla|vsftpd|proftpd|^220 .*ftp') { $guess = 'ftp' }
    elseif ($b -match 'esmtp|postfix|exim|(?i)^220 .*smtp') { $guess = 'smtp' }
    elseif ($b -match 'imap4|\* ok')                  { $guess = 'imap' }
    elseif ($b -match '^\+ok')                        { $guess = 'pop3' }
    elseif ($b -match '^tls ')                        { $guess = 'ssl' }
    elseif ($b -match 'http/\d|server:')              { $guess = 'http' }
    elseif ($b -match '\+pong|^-err')                 { $guess = 'redis' }
    elseif ($b -match '^rfb ')                        { $guess = 'vnc' }
    elseif ($b -match '^stat ')                       { $guess = 'memcached' }
    elseif ($b -match 'mysql|mariadb')                { $guess = 'mysql' }
    if (-not $guess) { return $Fallback }
    if ($Fallback -eq 'unknown' -or $Fallback -eq 'custom') { return $guess }
    return $Fallback
}

$scanScript = {
    param(
        [string]$Ip,
        [string]$HostName,
        [int]$Port,
        [int]$TimeoutMs,
        [bool]$GrabBanner,
        [hashtable]$ServiceMap
    )

    $result = [ordered]@{
        Port    = $Port
        State   = 'closed'
        Service = if ($ServiceMap.ContainsKey($Port)) { $ServiceMap[$Port] } else { 'unknown' }
        Banner  = ''
    }

    $client = $null
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $iar = $client.BeginConnect($Ip, $Port, $null, $null)
        $waited = $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)
        if (-not $waited) {
            $result.State = 'filtered'
            return [pscustomobject]$result
        }
        try { $client.EndConnect($iar) } catch {
            $result.State = 'closed'
            return [pscustomobject]$result
        }
        if (-not $client.Connected) {
            $result.State = 'closed'
            return [pscustomobject]$result
        }

        $result.State = 'open'
        if (-not $GrabBanner) { return [pscustomobject]$result }

        try {
            $stream = $client.GetStream()
            $rt = [Math]::Max(350, [int]($TimeoutMs / 2))
            $stream.ReadTimeout  = $rt
            $stream.WriteTimeout = $rt

            $tlsPorts  = @(443, 465, 636, 993, 995, 2376, 4443, 5986, 6443, 8443, 9443, 10443)
            $httpPorts = @(80, 8000, 8008, 8080, 8081, 8888, 3000, 5000, 9000, 9090, 10000, 18080)

            function Read-AsciiBanner([object]$Src, [int]$Size) {
                $buf = New-Object byte[] $Size
                $n = $Src.Read($buf, 0, $buf.Length)
                if ($n -le 0) { return '' }
                $raw = [System.Text.Encoding]::ASCII.GetString($buf, 0, $n)
                $clean = ($raw -replace '[\x00-\x08\x0b\x0c\x0e-\x1f]', '.' -replace '[\r\n]+', ' ').Trim()
                if ($clean.Length -gt 180) { $clean = $clean.Substring(0, 180) + '...' }
                return $clean
            }

            function Send-HttpHead([object]$Src, [string]$HostName) {
                $probe = "HEAD / HTTP/1.0`r`nHost: $HostName`r`nConnection: close`r`n`r`n"
                $bytes = [System.Text.Encoding]::ASCII.GetBytes($probe)
                $Src.Write($bytes, 0, $bytes.Length)
            }

            if ($tlsPorts -contains $Port) {
                try {
                    $ssl = New-Object System.Net.Security.SslStream($stream, $false, { $true })
                    $ssl.ReadTimeout  = $rt
                    $ssl.WriteTimeout = $rt
                    $ssl.AuthenticateAsClient($HostName)
                    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
                    $cn = $cert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
                    $result.Banner = "TLS $($ssl.SslProtocol)  CN=$cn"
                    Send-HttpHead $ssl $HostName
                    $extra = Read-AsciiBanner $ssl 512
                    if ($extra) { $result.Banner = "$($result.Banner)  $extra" }
                } catch {
                    if ([string]::IsNullOrWhiteSpace($result.Banner)) {
                        $result.Banner = 'TLS handshake failed / not TLS'
                    }
                }
            } else {
                if ($httpPorts -contains $Port) {
                    Send-HttpHead $stream $HostName
                } elseif ($Port -eq 6379) {
                    $bytes = [System.Text.Encoding]::ASCII.GetBytes("PING`r`n")
                    $stream.Write($bytes, 0, $bytes.Length)
                } elseif ($Port -eq 11211) {
                    $bytes = [System.Text.Encoding]::ASCII.GetBytes("stats`r`n")
                    $stream.Write($bytes, 0, $bytes.Length)
                }

                $result.Banner = Read-AsciiBanner $stream 512

                if ([string]::IsNullOrWhiteSpace($result.Banner) -and ($httpPorts -notcontains $Port)) {
                    try {
                        Send-HttpHead $stream $HostName
                        $result.Banner = Read-AsciiBanner $stream 512
                    } catch {}
                }
            }
        } catch {}

        return [pscustomobject]$result
    } catch {
        $result.State = 'closed'
        return [pscustomobject]$result
    } finally {
        if ($client) { try { $client.Close() } catch {} }
    }
}

$resolved = Resolve-ScanTarget -Name $Target
$portList = @(Get-PortList)
if ($portList.Count -eq 0) { throw 'no ports to scan' }

if (-not $PSBoundParameters.ContainsKey('Threads')) {
    if ($portList.Count -ge 20000) { $Threads = 250 }
    elseif ($portList.Count -ge 2000) { $Threads = 150 }
}

$scanIp   = $resolved.Primary
$scanHost = if ($resolved.Host) { $resolved.Host } else { $Target }

Write-KaiHTMark
$rule = '  ' + ('-' * 46)
Write-Host $rule -ForegroundColor DarkGray
Write-MetaLine 'Author'  'Kai_HT' Cyan
Write-MetaLine 'Contact' 'kaihtladiant@gmail.com' DarkCyan
Write-Host $rule -ForegroundColor DarkGray
Write-MetaLine 'Target'   $Target White
Write-MetaLine 'Resolved' $scanHost
Write-MetaLine 'Address'  ($resolved.Addresses -join ', ')
Write-MetaLine 'Scan'     ('{0} ports  ·  {1}ms  ·  {2} threads' -f $portList.Count, $TimeoutMs, $Threads)
Write-Host $rule -ForegroundColor DarkGray
Write-Host ""

$sw = [System.Diagnostics.Stopwatch]::StartNew()
$pool = [runspacefactory]::CreateRunspacePool(1, $Threads)
$pool.ApartmentState = 'MTA'
$pool.Open()

$inFlight = New-Object System.Collections.Generic.List[object]
$open = New-Object System.Collections.Generic.List[object]
$next = 0
$done = 0
$total = $portList.Count
$lastPct = -1

function Submit-PortScan {
    param([int]$Port)
    $ps = [powershell]::Create()
    $ps.RunspacePool = $pool
    [void]$ps.AddScript($scanScript).
        AddArgument($scanIp).
        AddArgument($scanHost).
        AddArgument($Port).
        AddArgument([int]$TimeoutMs).
        AddArgument((-not $NoBanner.IsPresent)).
        AddArgument($script:ServiceMap)
    [void]$inFlight.Add([pscustomobject]@{
        Pipe   = $ps
        Handle = $ps.BeginInvoke()
    })
}

while ($next -lt $total -and $inFlight.Count -lt $Threads) {
    Submit-PortScan -Port ([int]$portList[$next])
    $next++
}

while ($inFlight.Count -gt 0) {
    $progressed = $false
    for ($i = $inFlight.Count - 1; $i -ge 0; $i--) {
        $j = $inFlight[$i]
        if (-not $j.Handle.IsCompleted) { continue }
        $progressed = $true
        try {
            $out = $j.Pipe.EndInvoke($j.Handle)
            foreach ($row in @($out)) {
                if ($row -and $row.State -eq 'open') {
                    $row.Service = Infer-ServiceFromBanner -Banner $row.Banner -Fallback $row.Service
                    [void]$open.Add($row)
                }
            }
        } catch {
        } finally {
            $j.Pipe.Dispose()
            $inFlight.RemoveAt($i)
            $done++
            if ($next -lt $total) {
                Submit-PortScan -Port ([int]$portList[$next])
                $next++
            }
        }
    }
    $pct = if ($total -gt 0) { [int](($done * 100) / $total) } else { 100 }
    if ($pct -ne $lastPct -and ($pct % 5 -eq 0)) {
        Write-Progress -Activity "Scanning $Target" -Status "$done / $total  (open: $($open.Count))" -PercentComplete $pct
        $lastPct = $pct
    }
    if (-not $progressed -and $inFlight.Count -gt 0) { Start-Sleep -Milliseconds 15 }
}

Write-Progress -Activity "Scanning $Target" -Completed
$pool.Close()
$pool.Dispose()
$sw.Stop()

$sorted = @($open | Sort-Object Port)

if ($sorted.Count -eq 0) {
    Write-Host "  no open TCP ports." -ForegroundColor Yellow
} else {
    Write-Host ("  {0,-6} {1,-10} {2,-18} {3}" -f 'PORT', 'STATE', 'SERVICE', 'BANNER') -ForegroundColor Gray
    Write-Host ("  {0,-6} {1,-10} {2,-18} {3}" -f '----', '-----', '-------', '------') -ForegroundColor DarkGray
    foreach ($r in $sorted) {
        Write-Host ("  {0,-6} {1,-10} {2,-18} {3}" -f $r.Port, $r.State, $r.Service, $r.Banner) -ForegroundColor Green
    }
}

Write-Host ""
Write-Host $rule -ForegroundColor DarkGray
Write-Host ("  Open {0} / {1}  ·  {2:n1}s  ·  Kai_HT" -f $sorted.Count, $portList.Count, $sw.Elapsed.TotalSeconds) -ForegroundColor Cyan
Write-Host $rule -ForegroundColor DarkGray
Write-Host ""

$sorted | ForEach-Object {
    [pscustomobject]@{
        Target  = $Target
        Address = $scanIp
        Port    = $_.Port
        State   = $_.State
        Service = $_.Service
        Banner  = $_.Banner
    }
}
