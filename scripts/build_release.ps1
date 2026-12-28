$ErrorActionPreference = 'Stop'

$env:CARGO_HOME = 'E:\DevTools\cargo'
$env:RUSTUP_HOME = 'E:\DevTools\rustup'
$env:TEMP = 'E:\Temp'
$env:TMP = 'E:\Temp'
$env:PATH = "E:\DevTools\cargo\bin;$env:PATH"

$repoRoot = Split-Path -Parent $PSScriptRoot
$cargoToml = Get-Content -Raw -Encoding UTF8 (Join-Path $repoRoot 'Cargo.toml')
if ($cargoToml -notmatch 'version\s*=\s*"([^"]+)"') {
    throw "Không tìm thấy version trong Cargo.toml"
}
$version = $Matches[1]
Write-Host "Building Lá Chắn Số Windows v$version (ZIP + Setup EXE)..."

Push-Location $repoRoot
try {
    & cargo test --workspace
    if ($LASTEXITCODE -ne 0) { throw "cargo test thất bại ($LASTEXITCODE)" }

    & cargo build --release -p lachanso-app
    if ($LASTEXITCODE -ne 0) { throw "cargo build lachanso-app thất bại ($LASTEXITCODE)" }

    $appTargetExe = 'E:\Temp\lachanso-win-target\release\lachanso-win.exe'
    $distDir = Join-Path $repoRoot 'dist'
    New-Item -ItemType Directory -Path $distDir -Force | Out-Null
    Stop-Process -Name lachanso-win -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 400
    $distExe = Join-Path $distDir 'lachanso-win.exe'
    Copy-Item -Force $appTargetExe $distExe

    $pSelf = Start-Process -FilePath $distExe -ArgumentList '--self-check' -Wait -PassThru -NoNewWindow
    if ($pSelf.ExitCode -ne 0) { throw "lachanso-win --self-check thất bại ($($pSelf.ExitCode))" }

    # 1. Option 1: Portable ZIP
    $zipStage = 'E:\Temp\lachanso-win-stage'
    if (Test-Path $zipStage) { Remove-Item -Recurse -Force $zipStage }
    New-Item -ItemType Directory -Path (Join-Path $zipStage 'assets') -Force | Out-Null
    Copy-Item $distExe (Join-Path $zipStage 'lachanso-win.exe')
    Copy-Item (Join-Path $repoRoot 'README.md') (Join-Path $zipStage 'README.md')
    Copy-Item (Join-Path $repoRoot 'assets\semantic_model.bin') (Join-Path $zipStage 'assets\semantic_model.bin')
    Copy-Item (Join-Path $repoRoot 'assets\semantic_vocab.json') (Join-Path $zipStage 'assets\semantic_vocab.json')
    Copy-Item (Join-Path $repoRoot 'assets\lachanso.ico') (Join-Path $zipStage 'assets\lachanso.ico')

    $outZip = "E:\Temp\lachanso-win-v$version.zip"
    if (Test-Path $outZip) { Remove-Item -Force $outZip }
    Compress-Archive -Path "$zipStage\*" -DestinationPath $outZip -Force

    # 2. Option 2: Standalone Setup EXE (bundles lachanso-win.exe + assets + Start Menu + Uninstall)
    $env:LACHANSO_PAYLOAD_EXE = $appTargetExe
    & cargo build --release -p lachanso-setup
    if ($LASTEXITCODE -ne 0) { throw "cargo build lachanso-setup thất bại ($LASTEXITCODE)" }

    $setupTargetExe = 'E:\Temp\lachanso-win-target\release\lachanso-win-setup.exe'
    $distSetupExe = Join-Path $distDir 'lachanso-win-setup.exe'
    $outSetupExe = "E:\Temp\lachanso-win-setup-v$version.exe"
    Copy-Item -Force $setupTargetExe $distSetupExe
    Copy-Item -Force $setupTargetExe $outSetupExe

    $setupSha256 = (Get-FileHash $outSetupExe -Algorithm SHA256).Hash.ToLowerInvariant()
    $releaseDir = 'E:\Temp\lachanso-win-release'
    New-Item -ItemType Directory -Path $releaseDir -Force | Out-Null
    $versionJsonPath = Join-Path $releaseDir 'version.json'
    $manifestObj = [ordered]@{
        version  = $version
        setupUrl = "https://github.com/mambw/lachanso-win/releases/download/v$version/lachanso-win-setup-v$version.exe"
        sha256   = $setupSha256
        notes    = "Lá Chắn Số Windows v${version}: Lõi AI ngữ nghĩa song ngữ LCS2 (2,50 MiB), giải thích XAI tại thiết bị, phát hiện chuỗi thao túng đa lượt (Kill-Chain) và giao diện 2.0 đồng bộ 3 nền tảng."
    }
    $jsonText = $manifestObj | ConvertTo-Json -Depth 4
    [System.IO.File]::WriteAllText($versionJsonPath, $jsonText, [System.Text.UTF8Encoding]::new($false))

    Write-Host ("ZIP_OUT=" + $outZip + " Size=" + (Get-Item $outZip).Length)
    Write-Host ("EXE_OUT=" + $outSetupExe + " Size=" + (Get-Item $outSetupExe).Length)
    Write-Host ("SETUP_SHA256=" + $setupSha256)
    Write-Host ("VERSION_JSON=" + $versionJsonPath)
} finally {
    Remove-Item Env:LACHANSO_PAYLOAD_EXE -ErrorAction SilentlyContinue
    Pop-Location
}
