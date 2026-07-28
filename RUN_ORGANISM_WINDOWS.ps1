$ErrorActionPreference = "Stop"

function Write-Step($msg) { Write-Host "`n=== $msg ===" -ForegroundColor Cyan }
function Read-Env($key) {
  if (-not (Test-Path .\.env)) { return "" }
  $line = Get-Content .\.env | Where-Object { $_ -match "^$key=" } | Select-Object -First 1
  if (-not $line) { return "" }
  return ($line -replace "^$key=", "").Trim()
}
function Test-CDP($url) {
  try {
    $null = Invoke-RestMethod -Uri ($url.TrimEnd('/') + "/json/version") -TimeoutSec 2
    return $true
  } catch { return $false }
}

Write-Step "ALISX organism preflight"
if (-not (Test-Path .\.env)) {
  Write-Host "FAIL: .env not found. Create .env yourself from .env.example, then run again." -ForegroundColor Red
  exit 2
}

$target = Read-Env "ALISX_TARGET_URL"
$hosts = Read-Env "ALISX_ALLOWED_HOSTS"
$a = Read-Env "ALISX_ACTOR_A_CDP_URL"
$b = Read-Env "ALISX_ACTOR_B_CDP_URL"
if ([string]::IsNullOrWhiteSpace($a)) { $a = "http://127.0.0.1:9222" }
if ([string]::IsNullOrWhiteSpace($b)) { $b = "http://127.0.0.1:9333" }

if ([string]::IsNullOrWhiteSpace($target) -or -not ($target -match '^https?://')) { Write-Host "FAIL: ALISX_TARGET_URL must be http(s) absolute URL" -ForegroundColor Red; exit 2 }
if ([string]::IsNullOrWhiteSpace($hosts)) { Write-Host "FAIL: ALISX_ALLOWED_HOSTS is empty" -ForegroundColor Red; exit 2 }
if (-not (Test-CDP $a)) { Write-Host "FAIL: Account A Chrome CDP not reachable: $a" -ForegroundColor Red; exit 2 }
if (-not (Test-CDP $b)) { Write-Host "FAIL: Account B Chrome CDP not reachable: $b" -ForegroundColor Red; exit 2 }

Write-Host "OK: .env found"
Write-Host "OK: target=$target"
Write-Host "OK: hosts=$hosts"
Write-Host "OK: Actor A CDP=$a"
Write-Host "OK: Actor B CDP=$b"
Write-Host "No dependency install. No browser launch. Existing .venv / existing Chrome only."

Write-Step "Run complete organism"
Write-Host "The system will attach to both Chrome profiles now."
Write-Host "After it says: Browse BOTH accounts now, do real workflows in BOTH browsers."
Write-Host "Then press ENTER in this terminal. After ENTER it will run capture -> object corpus -> attack matrix -> verifier -> report."

alisx-pipeline organism

Write-Step "Outputs"
Write-Host "Summary:  out\stage2\professional_real_matrix_v9\summary.json"
Write-Host "Corpus:   out\stage2\professional_real_matrix_v9\object_corpus.json"
Write-Host "Targets:  out\stage2\professional_real_matrix_v9\selected_targets.json"
Write-Host "Findings: out\stage2\professional_real_matrix_v9\verified_findings.jsonl"
Write-Host "Report:   out\stage2\professional_real_matrix_v9\report.md"
Write-Host "Stage3:   out\stage3"
