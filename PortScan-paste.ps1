# File-less paste for a PowerShell session. Set $t, optionally $ports, then run.
# Concurrent 1-65535 scan: use PortScan.ps1 -Full instead of this loop.

$t = 'TARGET'          # IP or domain
$timeout = 800
# $ports = 21,22,80,443,8080,8443
# $ports = 1..65535    # every TCP port (slow: sequential)
$svc = @{
    21='ftp';22='ssh';23='telnet';25='smtp';53='domain';80='http';110='pop3'
    135='msrpc';139='netbios-ssn';143='imap';389='ldap';443='https';445='microsoft-ds'
    465='smtps';587='submission';993='imaps';995='pop3s';1433='ms-sql-s';1521='oracle'
    3306='mysql';3389='ms-wbt-server';5432='postgresql';5900='vnc';5985='wsman'
    6379='redis';8080='http-proxy';8443='https-alt';9200='elasticsearch';27017='mongodb'
}
if (-not $ports) { $ports = @($svc.Keys | Sort-Object) }
$http = 80,8000,8080,8081,8888
$ipObj = [System.Net.Dns]::GetHostAddresses($t) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1
if (-not $ipObj) { $ipObj = [System.Net.Dns]::GetHostAddresses($t)[0] }
$ip = $ipObj.IPAddressToString
Write-Host ""
Write-Host '  Kai_HT  ·  TCP PortScan' -ForegroundColor Cyan
Write-Host '  Author   Kai_HT' -ForegroundColor Gray
Write-Host '  Contact  kaihtladiant@gmail.com' -ForegroundColor DarkGray
Write-Host ('  {0} ({1})  ·  {2} ports' -f $t, $ip, $ports.Count) -ForegroundColor DarkGray
Write-Host ""
foreach ($p in $ports) {
    $c = New-Object Net.Sockets.TcpClient
    try {
        $h = $c.BeginConnect($ip, $p, $null, $null)
        if (-not $h.AsyncWaitHandle.WaitOne($timeout, $false)) { continue }
        try { $c.EndConnect($h) } catch { continue }
        if (-not $c.Connected) { continue }
        $name = if ($svc.ContainsKey($p)) { $svc[$p] } else { 'unknown' }
        $banner = ''
        try {
            $s = $c.GetStream(); $s.ReadTimeout = 600
            if ($http -contains $p) {
                $b = [Text.Encoding]::ASCII.GetBytes("HEAD / HTTP/1.0`r`nHost: $t`r`n`r`n")
                $s.Write($b, 0, $b.Length)
            }
            $buf = New-Object byte[] 256
            $n = $s.Read($buf, 0, $buf.Length)
            if ($n -gt 0) {
                $banner = ([Text.Encoding]::ASCII.GetString($buf, 0, $n) -replace '[\x00-\x1f]+', ' ').Trim()
            }
        } catch {}
        Write-Host (('TCP {0,-5} open  {1,-16} {2}' -f $p, $name, $banner)) -ForegroundColor Green
    } catch {
    } finally { $c.Close() }
}
Write-Host ""
Write-Host '  Kai_HT' -ForegroundColor DarkGray
