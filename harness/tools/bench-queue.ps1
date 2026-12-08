# Queue runner: finishes the 7B/9B matrix that got cut off.
# qwen3.5:9b heldout+main, deepseek-r1:7b brutal+main, qwen2.5:7b extreme.
$ErrorActionPreference = 'Continue'
Set-Location 'D:\Project_workspace\JS_SCANNER'
$runs = @(
    @{ model = 'qwen3.5:9b';      suite = '--heldout' },
    @{ model = 'qwen3.5:9b';      suite = '' },
    @{ model = 'deepseek-r1:7b';  suite = '--brutal' },
    @{ model = 'deepseek-r1:7b';  suite = '' },
    @{ model = 'qwen2.5:7b';      suite = '--extreme' }
)
foreach ($r in $runs) {
    $name = if ($r.suite -eq '') { 'main' } else { $r.suite.TrimStart('-') }
    $tag = switch ($r.model) { 'qwen3.5:9b' { 'q35' } 'deepseek-r1:7b' { 'r1wide' } default { 'q25' } }
    $log = "D:\Project_workspace\JS_SCANNER\judge-$tag-$name.log"
    Remove-Item $log -ErrorAction SilentlyContinue
    Remove-Item "$log.err" -ErrorAction SilentlyContinue
    $args = @('harness\tools\secret-judge-bench.py')
    if ($r.suite) { $args += $r.suite }
    $args += @('--models', $r.model, '--json', "judge-$tag-$name.json")
    Write-Output ("RUN {0} {1} at {2}" -f $r.model, $name, (Get-Date -Format 'HH:mm:ss'))
    $p = Start-Process -FilePath 'py' -ArgumentList $args -WorkingDirectory 'D:\Project_workspace\JS_SCANNER' -RedirectStandardOutput $log -RedirectStandardError "$log.err" -PassThru -NoNewWindow -Wait
    Write-Output ("DONE {0} {1} exit={2} at {3}" -f $r.model, $name, $p.ExitCode, (Get-Date -Format 'HH:mm:ss'))
}
Write-Output 'QUEUE COMPLETE'
