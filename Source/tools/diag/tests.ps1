# tests.ps1 - HTTPS check of several URLs through .NET (HttpWebRequest -> SslStream -> schannel.dll)
# Works in PowerShell 2.0. Run:  powershell -File tests.ps1
# Results are shown on screen and saved in tests_ps_log.txt next to this script.
#
# $KeepAlive = $false : every request opens (and closes) its own connection, so every URL
#                       does a full TLS handshake.
# $KeepAlive = $true  : .NET may reuse open connections (like WebClient does by default).

$KeepAlive = $false
$UserAgent = "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)"

$urls = @(
  "https://en.wikipedia.org",
  "https://www.microsoft.com",
  "https://web.archive.org",
  "https://github.com",
  "https://reactos.org",
  "https://www.youtube.com",
  "https://duckduckgo.com",
  "https://www.google.com"
)

$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $dir) { $dir = "." }
$log = Join-Path $dir "tests_ps_log.txt"
"Test run " + (Get-Date) + "  KeepAlive=" + $KeepAlive | Out-File $log

function Get-Page($u) {
  $r = [Net.HttpWebRequest]::Create($u)
  $r.UserAgent = $UserAgent
  $r.KeepAlive = $KeepAlive
  $r.Timeout = 30000
  $resp = $r.GetResponse()
  $sr = New-Object IO.StreamReader($resp.GetResponseStream())
  $text = $sr.ReadToEnd()
  $sr.Close()
  $resp.Close()
  return $text.Length
}

foreach ($u in $urls) {
  $line = ""
  try {
    $n = Get-Page $u
    $line = "OK - $u ($n chars)"
  } catch {
    $msg = $_.Exception.Message
    $e = $_.Exception.InnerException
    while ($e -ne $null) { $msg = $msg + " | " + $e.Message; $e = $e.InnerException }
    $line = "ERROR - $u ($msg)"
  }
  $line
  $line | Out-File $log -Append
}

"" | Out-File $log -Append
"Results saved in $log"
