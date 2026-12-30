param(
    [int]$Port = 8787,
    [string]$Db = "hvault.db"
)

$ErrorActionPreference = "Stop"

# 1. Resolve CREEM_API_KEY from environment or ~/.creem/config.json (no hardcoded secrets).
if (-not $env:CREEM_API_KEY) {
    $creemCfgPath = Join-Path $HOME ".creem\config.json"
    if (Test-Path $creemCfgPath) {
        $creemCfg = Get-Content $creemCfgPath -Raw | ConvertFrom-Json
        if ($creemCfg.api_key) {
            $env:CREEM_API_KEY = $creemCfg.api_key
        }
    }
}
if (-not $env:CREEM_API_KEY) {
    Write-Error "CREEM_API_KEY is not set and ~/.creem/config.json was not found. Run 'creem login --api-key creem_test_...' first."
    exit 1
}

# 2. Pick a bindable local port (avoids Windows Hyper-V/WinNAT excluded ports like 8080).
function Find-FreePort([int]$StartPort) {
    for ($p = $StartPort; $p -lt ($StartPort + 50); $p++) {
        $listener = $null
        try {
            $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $p)
            $listener.Start()
            return $p
        } catch {
            continue
        } finally {
            if ($listener) { $listener.Stop() }
        }
    }
    throw "Could not find a free port in range $StartPort..$($StartPort + 49)"
}

$chosenPort = Find-FreePort $Port
if ($chosenPort -ne $Port) {
    Write-Host "Port $Port is unavailable/reserved on Windows; using port $chosenPort instead." -ForegroundColor Yellow
}

$baseUrl = "http://localhost:$chosenPort"
$webhookUrl = "http://127.0.0.1:$chosenPort/v1/webhooks/creem"

$outLog = Join-Path $env:TEMP ("creem-listen-out-" + [guid]::NewGuid().ToString("N") + ".log")
$errLog = Join-Path $env:TEMP ("creem-listen-err-" + [guid]::NewGuid().ToString("N") + ".log")
$creemProc = $null

try {
    # 3. Start creem webhook forwarder in the background and capture the signing secret.
    Write-Host "Starting Creem webhook forwarder -> $webhookUrl ..." -ForegroundColor Cyan
    $creemProc = Start-Process -FilePath "cmd.exe" `
        -ArgumentList "/c", "creem listen --no-color --forward-to $webhookUrl" `
        -RedirectStandardOutput $outLog `
        -RedirectStandardError $errLog `
        -PassThru `
        -NoNewWindow

    $secret = $null
    $deadline = (Get-Date).AddSeconds(20)
    while ((Get-Date) -lt $deadline) {
        if ($creemProc.HasExited) {
            $errText = if (Test-Path $errLog) { Get-Content $errLog -Raw } else { "" }
            $outText = if (Test-Path $outLog) { Get-Content $outLog -Raw } else { "" }
            throw "creem listen exited unexpectedly (code $($creemProc.ExitCode)): $outText $errText"
        }
        if (Test-Path $outLog) {
            $content = Get-Content $outLog -Raw -ErrorAction SilentlyContinue
            if ($content -match '(whsec_[A-Za-z0-9]+)') {
                $secret = $Matches[1]
                break
            }
        }
        Start-Sleep -Milliseconds 250
    }

    if (-not $secret) {
        throw "Timed out waiting for Creem webhook signing secret from 'creem listen'."
    }

    $env:CREEM_WEBHOOK_SECRET = $secret
    $env:HVAULT_ADDR = "127.0.0.1:$chosenPort"
    $env:HVAULT_PUBLIC_URL = $baseUrl
    $env:HVAULT_DB = $Db

    Write-Host ""
    Write-Host "Creem webhook forwarder ready (signing secret captured automatically)." -ForegroundColor Green
    Write-Host "  Landing page:  $baseUrl/" -ForegroundColor Cyan
    Write-Host "  Pricing page:  $baseUrl/pricing" -ForegroundColor Cyan
    Write-Host "  Member portal: $baseUrl/member" -ForegroundColor Cyan
    Write-Host "  Install (Win): irm $baseUrl/install.ps1 | iex" -ForegroundColor Cyan
    Write-Host "Press Ctrl-C to stop both hvaultd and creem listen." -ForegroundColor DarkGray
    Write-Host ""

    # 4. Run hvaultd in the foreground.
    & go run ./cmd/hvaultd --dev-auth
} finally {
    if ($creemProc -and -not $creemProc.HasExited) {
        Write-Host "`nStopping Creem webhook forwarder..." -ForegroundColor DarkGray
        & taskkill /PID $creemProc.Id /T /F 2>$null | Out-Null
    }
    Remove-Item $outLog, $errLog -Force -ErrorAction SilentlyContinue
}
