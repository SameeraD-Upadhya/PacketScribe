<#
.SYNOPSIS
    Master build, test, analyse, and plot runner for PacketScribe (Windows PowerShell).

.EXAMPLE
    .\scripts\run.ps1 -RunTests
    .\scripts\run.ps1 -InputFile capture.pcapng -OutDir reports\run1
    .\scripts\run.ps1 -InputFile capture.pcapng -OutDir reports\run1 -Preset debug -RunTests -CompareTshark
#>
[CmdletBinding()]
param(
    [string]$InputFile = "",
    [string]$OutDir = "reports\latest",
    [ValidateSet("debug", "release", "asan", "asan-ubsan")]
    [string]$Preset = "release",
    [string]$Config = "config\default.ini",
    [int]$FlowId = 0,
    [int]$Top = 20,
    [switch]$SkipBuild,
    [switch]$RunTests,
    [switch]$CompareTshark
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot
try {
    # Ensure WinLibs GCC/CMake/Ninja is on PATH when installed via WinGet
    if (-not (Get-Command cmake -ErrorAction SilentlyContinue)) {
        $wlPkg = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages" -Filter "*WinLibs*" -Directory -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($wlPkg) {
            $wlBin = Join-Path $wlPkg.FullName "mingw64\bin"
            if (Test-Path $wlBin) {
                $env:Path = "$wlBin;$env:Path"
            }
        }
    }

    if (-not (Get-Command cmake -ErrorAction SilentlyContinue)) {
        throw "cmake not found on PATH. Install CMake 3.21+ or add WinLibs/MSVC to PATH."
    }

    if (-not $SkipBuild) {
        Write-Host "==> Configuring ($Preset)" -ForegroundColor Cyan
        cmake --preset $Preset
        if ($LASTEXITCODE -ne 0) { throw "CMake configure failed ($LASTEXITCODE)" }

        Write-Host "==> Building ($Preset)" -ForegroundColor Cyan
        cmake --build --preset $Preset
        if ($LASTEXITCODE -ne 0) { throw "CMake build failed ($LASTEXITCODE)" }
    }

    $shouldTest = $RunTests -or [string]::IsNullOrWhiteSpace($InputFile)
    if ($shouldTest) {
        Write-Host "==> Running C++ tests ($Preset)" -ForegroundColor Cyan
        ctest --preset $Preset --output-on-failure
        if ($LASTEXITCODE -ne 0) { throw "CTest failed ($LASTEXITCODE)" }

        Write-Host "==> Running Python plot tests" -ForegroundColor Cyan
        python -m unittest tests/test_plot.py -v
        if ($LASTEXITCODE -ne 0) { throw "Python plot tests failed ($LASTEXITCODE)" }
    }

    if ([string]::IsNullOrWhiteSpace($InputFile)) {
        Write-Host "`nBuild and tests complete. Pass -InputFile <capture.pcapng> to analyse a capture." -ForegroundColor Green
        exit 0
    }

    if (-not (Test-Path $InputFile)) {
        throw "Input capture not found: $InputFile"
    }

    $ExePath = Join-Path $RepoRoot "build\$Preset\packetscribe.exe"
    if (-not (Test-Path $ExePath)) {
        throw "Executable not found: $ExePath (remove -SkipBuild to build it)"
    }

    $AnalyzeArgs = @("analyze", $InputFile, "--out", $OutDir)
    if (-not [string]::IsNullOrWhiteSpace($Config) -and (Test-Path $Config)) {
        $AnalyzeArgs += @("--config", $Config)
    }
    if ($FlowId -gt 0) {
        $AnalyzeArgs += @("--flow", "$FlowId")
    }

    Write-Host "==> Analysing $InputFile -> $OutDir" -ForegroundColor Cyan
    & $ExePath @AnalyzeArgs
    if ($LASTEXITCODE -ne 0) { throw "packetscribe analyze failed ($LASTEXITCODE)" }

    Write-Host "==> Generating plots and findings (--top $Top)" -ForegroundColor Cyan
    python scripts\plot.py $OutDir --top $Top
    if ($LASTEXITCODE -ne 0) { throw "plot.py failed ($LASTEXITCODE)" }

    if ($CompareTshark) {
        Write-Host "==> Comparing against tshark" -ForegroundColor Cyan
        python scripts\compare_tshark.py $InputFile $OutDir
        if ($LASTEXITCODE -eq 3) {
            Write-Warning "tshark comparison skipped (tshark not installed)."
        } elseif ($LASTEXITCODE -ne 0) {
            throw "compare_tshark.py failed ($LASTEXITCODE)"
        }
    }

    Write-Host "`nDone. Reports written to: $OutDir" -ForegroundColor Green
}
finally {
    Pop-Location
}
