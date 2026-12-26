# dotnet-diag.ps1 - diagnoses HTTPS through the .NET Framework (SslStream / HttpWebRequest -> schannel.dll)
# Works in PowerShell 2.0 (no compiler needed). Run:   powershell -File dotnet-diag.ps1
#   powershell -File dotnet-diag.ps1 https://github.com https://web.archive.org     (URLs on the command line)
# Without arguments the https:// lines of urls.txt (next to this script) are used.
#
# Every URL is tested $Repeat times. For each try the script reports phase by phase, with timings:
#   DNS      name resolution
#   TCP      connect to port 443
#   TLS      SslStream.AuthenticateAsClient (certificate errors are only reported, not enforced)
#   RAW      HTTP request over that SslStream (status line and bytes received)
#   WEB      HttpWebRequest with normal certificate validation (what applications really do)
# so a failure shows WHERE it happens. Everything is also written to dotnet_diag_log.txt.
# For the DLL side switch on the log first (debug\debug-on.reg), start a NEW PowerShell, run this
# script, and send dotnet_diag_log.txt together with C:\schannel-wolfssl.log (or %TEMP%\schannel-wolfssl.log).

$Repeat    = 3        # tries per URL
$TimeoutMs = 20000    # per phase
$DelayMs   = 0        # pause between tries
$UserAgent = "Mozilla/5.0 (Windows NT 5.1; rv:52.0) Gecko/20100101 Firefox/52.0"

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $here) { $here = "." }
$logFile = Join-Path $here "dotnet_diag_log.txt"
"dotnet-diag" | Out-File $logFile -Encoding UTF8

function Say($t) {
  Write-Host $t
  $t | Out-File $logFile -Append -Encoding UTF8
}

function Get-ExText($e) {
  $s = ""
  while ($e -ne $null) {
    if ($s -ne "") { $s = $s + " | " }
    $s = $s + $e.GetType().Name + ": " + $e.Message
    $e = $e.InnerException
  }
  return $s
}

function Test-Once($url, $stats) {
  $uri = New-Object Uri($url)
  $h = $uri.Host
  $port = $uri.Port
  $path = $uri.PathAndQuery
  $ip = $null

  # ---- DNS
  $sw = [Diagnostics.Stopwatch]::StartNew()
  try {
    $addrs = [Net.Dns]::GetHostAddresses($h)
    foreach ($a in $addrs) {
      if ($ip -eq $null -and $a.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) { $ip = $a }
    }
    if ($ip -eq $null) { $ip = $addrs[0] }
    Say ("  DNS  OK    " + $sw.ElapsedMilliseconds + " ms   " + $ip)
    $stats["dns"] = $stats["dns"] + 1
  } catch {
    Say ("  DNS  FAIL  " + $sw.ElapsedMilliseconds + " ms   " + (Get-ExText $_.Exception))
    return
  }

  # ---- TCP
  $client = New-Object Net.Sockets.TcpClient
  $client.ReceiveTimeout = $TimeoutMs
  $client.SendTimeout = $TimeoutMs
  $sw = [Diagnostics.Stopwatch]::StartNew()
  try {
    $client.Connect($ip, $port)
    Say ("  TCP  OK    " + $sw.ElapsedMilliseconds + " ms")
    $stats["tcp"] = $stats["tcp"] + 1
  } catch {
    Say ("  TCP  FAIL  " + $sw.ElapsedMilliseconds + " ms   " + (Get-ExText $_.Exception))
    try { $client.Close() } catch { }
    return
  }

  # ---- TLS handshake (SslStream)
  $global:diagPolicy = "callback not called"
  $cb = [Net.Security.RemoteCertificateValidationCallback]{ param($s, $c, $ch, $e) $global:diagPolicy = [string]$e; $true }
  $ssl = New-Object Net.Security.SslStream($client.GetStream(), $false, $cb)
  $ssl.ReadTimeout = $TimeoutMs
  $ssl.WriteTimeout = $TimeoutMs
  $tlsOk = $false
  $sw = [Diagnostics.Stopwatch]::StartNew()
  try {
    $ssl.AuthenticateAsClient($h)
    $tlsOk = $true
    $stats["tls"] = $stats["tls"] + 1
    Say ("  TLS  OK    " + $sw.ElapsedMilliseconds + " ms   " + $ssl.SslProtocol + ", " + $ssl.CipherAlgorithm + " " + $ssl.CipherStrength + " bit, hash " + $ssl.HashAlgorithm + ", kx " + $ssl.KeyExchangeAlgorithm)
    Say ("       certificate policy errors: " + $global:diagPolicy)
    $rc = $ssl.RemoteCertificate
    if ($rc -ne $null) {
      $x = New-Object Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $rc
      Say ("       cert: " + $x.Subject + "  | issuer: " + $x.Issuer + "  | " + $x.NotBefore.ToString("yyyy-MM-dd") + " .. " + $x.NotAfter.ToString("yyyy-MM-dd"))
    }
  } catch {
    Say ("  TLS  FAIL  " + $sw.ElapsedMilliseconds + " ms   " + (Get-ExText $_.Exception))
  }

  # ---- HTTP request over the SslStream
  if ($tlsOk) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $total = 0
    $first = ""
    try {
      $req = "GET " + $path + " HTTP/1.1`r`nHost: " + $h + "`r`nUser-Agent: " + $UserAgent + "`r`nAccept: */*`r`nConnection: close`r`n`r`n"
      $bytes = [Text.Encoding]::ASCII.GetBytes($req)
      $ssl.Write($bytes, 0, $bytes.Length)
      $ssl.Flush()
      $buf = New-Object byte[] 8192
      while ($true) {
        $n = $ssl.Read($buf, 0, $buf.Length)
        if ($n -le 0) { break }
        if ($total -eq 0) {
          $txt = [Text.Encoding]::ASCII.GetString($buf, 0, $n)
          $i = $txt.IndexOf("`r")
          if ($i -gt 0) { $first = $txt.Substring(0, $i) } else { $first = $txt.Substring(0, [Math]::Min(60, $txt.Length)) }
        }
        $total = $total + $n
        if ($total -gt 2000000) { break }
      }
      if ($total -gt 0) {
        $stats["raw"] = $stats["raw"] + 1
        Say ("  RAW  OK    " + $sw.ElapsedMilliseconds + " ms   " + $first + "  (" + $total + " bytes)")
      } else {
        Say ("  RAW  FAIL  " + $sw.ElapsedMilliseconds + " ms   connection closed without any data")
      }
    } catch {
      Say ("  RAW  FAIL  " + $sw.ElapsedMilliseconds + " ms   after " + $total + " bytes: " + (Get-ExText $_.Exception))
    }
  }
  try { $ssl.Close() } catch { }
  try { $client.Close() } catch { }

  # ---- HttpWebRequest, normal certificate validation
  $sw = [Diagnostics.Stopwatch]::StartNew()
  try {
    $r = [Net.HttpWebRequest]::Create($url)
    $r.UserAgent = $UserAgent
    $r.KeepAlive = $false
    $r.Timeout = $TimeoutMs
    $resp = $r.GetResponse()
    $code = [int]$resp.StatusCode
    $sr = New-Object IO.StreamReader($resp.GetResponseStream())
    $t = $sr.ReadToEnd()
    $sr.Close()
    $resp.Close()
    $stats["web"] = $stats["web"] + 1
    Say ("  WEB  OK    " + $sw.ElapsedMilliseconds + " ms   HTTP " + $code + ", " + $t.Length + " chars")
  } catch {
    $we = $_.Exception
    while ($we -ne $null -and -not ($we -is [Net.WebException])) { $we = $we.InnerException }
    if ($we -ne $null -and $we.Status -eq [Net.WebExceptionStatus]::ProtocolError) {
      $stats["web"] = $stats["web"] + 1
      Say ("  WEB  OK    " + $sw.ElapsedMilliseconds + " ms   TLS fine, the server answered with an HTTP error status: " + $we.Message)
    } else {
      Say ("  WEB  FAIL  " + $sw.ElapsedMilliseconds + " ms   " + (Get-ExText $_.Exception))
    }
  }
}

# ---------------------------------------------------------------- header
Say ("dotnet-diag  " + (Get-Date))
Say ("PowerShell " + $host.Version + ", CLR " + [Environment]::Version + ", " + [Environment]::OSVersion.VersionString)
Say ("ServicePointManager.SecurityProtocol = " + [Net.ServicePointManager]::SecurityProtocol)
try {
  $sc = [Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $env:windir "system32\schannel.dll"))
  Say ("system32\schannel.dll: version " + $sc.FileVersion + "  (" + $sc.LegalCopyright + ")")
} catch { Say "system32\schannel.dll: not readable" }
$dbg = $null
try { $dbg = (Get-ItemProperty "HKLM:\SOFTWARE\schannel-wolfssl" -ErrorAction SilentlyContinue).Debug } catch { }
if ($dbg -eq 1) { Say "DLL log (registry value Debug): ON" } else { Say "DLL log (registry value Debug): off (run debug-on.reg and start a new PowerShell to log)" }
Say ("Repeat = " + $Repeat + ", timeout = " + $TimeoutMs + " ms")

# ---------------------------------------------------------------- URLs
$urls = @()
if ($args.Count -gt 0) {
  foreach ($a in $args) { $urls += [string]$a }
} else {
  $listFile = Join-Path $here "urls.txt"
  if (Test-Path $listFile) {
    foreach ($line in (Get-Content $listFile)) {
      $l = $line.Trim()
      if ($l -eq "" -or $l.StartsWith("#") -or $l.StartsWith(";")) { continue }
      if ($l -match '^http://') { continue }
      if (-not ($l -match '^https://')) { $l = "https://" + $l }
      $urls += $l
    }
  }
}
if ($urls.Count -eq 0) { $urls = @("https://example.com", "https://github.com") }

# ---------------------------------------------------------------- run
$summary = @()
foreach ($url in $urls) {
  Say ""
  Say ("######## " + $url + " ########")
  $stats = @{ dns = 0; tcp = 0; tls = 0; raw = 0; web = 0 }
  for ($i = 1; $i -le $Repeat; $i++) {
    Say ("-- try " + $i + " of " + $Repeat)
    Test-Once $url $stats
    if ($DelayMs -gt 0) { Start-Sleep -Milliseconds $DelayMs }
  }
  $summary += ($url + "   DNS " + $stats["dns"] + "/" + $Repeat + "  TCP " + $stats["tcp"] + "/" + $Repeat + "  TLS " + $stats["tls"] + "/" + $Repeat + "  RAW " + $stats["raw"] + "/" + $Repeat + "  WEB " + $stats["web"] + "/" + $Repeat)
}

Say ""
Say "======== summary (successful tries) ========"
foreach ($s in $summary) { Say $s }
Say ""
Say ("Saved in " + $logFile)
