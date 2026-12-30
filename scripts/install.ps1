param(
    [string]$ApiUrl = $(if ($env:HVAULT_API_URL) { $env:HVAULT_API_URL } else { "http://localhost:8080" }),
    [string]$InstallDir = $(if ($env:HVAULT_INSTALL_DIR) { $env:HVAULT_INSTALL_DIR } else { Join-Path $HOME ".hvault\bin" })
)

$ErrorActionPreference = "Stop"
$ApiUrl = $ApiUrl.TrimEnd("/")

$arch = switch -Regex ($env:PROCESSOR_ARCHITECTURE) {
    "ARM64" { "arm64" }
    default { "amd64" }
}

$BinPath = Join-Path $InstallDir "hvault.exe"
$DownloadUrl = "$ApiUrl/downloads/hvault/windows/$arch"

Write-Host "Installing hvault (windows/$arch) from $DownloadUrl ..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$TmpBin = "$BinPath.tmp"
Invoke-WebRequest -UseBasicParsing -Uri $DownloadUrl -OutFile $TmpBin
Move-Item -Force $TmpBin $BinPath
Write-Host "Installed hvault -> $BinPath" -ForegroundColor Green

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not $userPath) { $userPath = "" }
$segments = $userPath -split ";" | Where-Object { $_ -ne "" }
if ($segments -notcontains $InstallDir) {
    $newUserPath = if ($userPath) { "$userPath;$InstallDir" } else { $InstallDir }
    [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
    Write-Host "Added $InstallDir to your User PATH (new terminals will have 'hvault' available)." -ForegroundColor Yellow
}
if (($env:Path -split ";") -notcontains $InstallDir) {
    $env:Path = "$InstallDir;$env:Path"
}

Write-Host ""
& $BinPath install-skill
Write-Host ""
& $BinPath login --no-skill --api-url $ApiUrl
