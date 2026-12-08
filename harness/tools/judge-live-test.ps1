# Live judge test: POST judge-secrets on the newest upstox scan, log outcome.
$ErrorActionPreference = 'Continue'
$scanId = 'scan-1796587382048018483'
Write-Output ("start {0}" -f (Get-Date -Format 'HH:mm:ss'))
try {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $res = Invoke-RestMethod -Uri ("http://127.0.0.1:8080/api/scans/{0}/judge-secrets" -f $scanId) -Method Post -Body '{}' -ContentType 'application/json' -TimeoutSec 900
    $sw.Stop()
    Write-Output ("elapsed={0:N1}s" -f $sw.Elapsed.TotalSeconds)
    Write-Output ("model={0} judged={1} credential={2} publishable={3} noise={4}" -f $res.model, $res.judged, $res.credential, $res.publishable, $res.noise)
} catch {
    Write-Output ("FAIL {0}" -f $_.Exception.Message)
    if ($_.ErrorDetails.Message) { Write-Output $_.ErrorDetails.Message }
}
Write-Output ("done {0}" -f (Get-Date -Format 'HH:mm:ss'))
Write-Output '=== sample judged rows ==='
try {
    $r = Invoke-RestMethod -Uri ("http://127.0.0.1:8080/api/scans/{0}/secrets?max_rows=500" -f $scanId) -TimeoutSec 30
    $rows = if ($r.secrets) { $r.secrets } elseif ($r.items) { $r.items } else { $r }
    $judged = $rows | Where-Object { $_.judge_verdict }
    Write-Output ("judged_rows_visible={0}" -f $judged.Count)
    $judged | Select-Object -First 10 | ForEach-Object {
        Write-Output ("[{0}] {1} :: {2}" -f $_.judge_verdict, $_.value.Substring(0, [Math]::Min(40, $_.value.Length)), $_.judge_reason)
    }
} catch {
    Write-Output ("sample FAIL {0}" -f $_.Exception.Message)
}
