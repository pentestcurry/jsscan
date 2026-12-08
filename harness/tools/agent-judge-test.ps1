# Prove jsscan_judge_secrets through the real agent chat path.
$ErrorActionPreference = 'Continue'
$body = @{
    message = 'Please judge the unjudged secret residue on scan scan-1796587382048018483 using jsscan_judge_secrets, then summarize the counts.'
} | ConvertTo-Json
Write-Output ("start {0}" -f (Get-Date -Format 'HH:mm:ss'))
try {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $res = Invoke-RestMethod -Uri 'http://127.0.0.1:8080/api/agent/chat' -Method Post -Body $body -ContentType 'application/json' -TimeoutSec 900
    $sw.Stop()
    Write-Output ("elapsed={0:N1}s" -f $sw.Elapsed.TotalSeconds)
    Write-Output ("reply: {0}" -f $res.reply)
} catch {
    Write-Output ("FAIL {0}" -f $_.Exception.Message)
    if ($_.ErrorDetails.Message) { Write-Output $_.ErrorDetails.Message }
}
Write-Output ("done {0}" -f (Get-Date -Format 'HH:mm:ss'))
Write-Output '=== recent agent events ==='
try {
    $ev = Invoke-RestMethod -Uri 'http://127.0.0.1:8080/api/agent/events?limit=12' -TimeoutSec 15
    $rows = if ($ev.events) { $ev.events } elseif ($ev.items) { $ev.items } else { $ev }
    $rows | Select-Object -Last 12 | ForEach-Object {
        $t = if ($_.kind) { $_.kind } elseif ($_.event_type) { $_.event_type } else { '?' }
        $m = if ($_.message) { $_.message } elseif ($_.detail) { $_.detail } else { '' }
        if ($m.Length -gt 160) { $m = $m.Substring(0,160) + '…' }
        Write-Output ("[{0}] {1}" -f $t, $m)
    }
} catch {
    Write-Output ("events FAIL {0}" -f $_.Exception.Message)
}
