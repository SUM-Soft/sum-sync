Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    function Invoke-Step {
        param(
            [Parameter(Mandatory = $true)][string]$Label,
            [Parameter(Mandatory = $true)][scriptblock]$Action
        )
        Write-Host "==> $Label" -ForegroundColor Cyan
        & $Action
        if ($LASTEXITCODE -ne 0) {
            throw "Step failed with exit code ${LASTEXITCODE}: $Label"
        }
    }

    Invoke-Step "[1/5] cargo fmt --all -- --check" {
        cargo fmt --all -- --check
    }

    Invoke-Step "[2/5] cargo clippy --workspace --all-targets --locked -- -D warnings" {
        cargo clippy --workspace --all-targets --locked -- -D warnings
    }

    Invoke-Step "[3/5] RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps --locked" {
        $prevRustdocFlags = $env:RUSTDOCFLAGS
        try {
            $env:RUSTDOCFLAGS = "-D warnings"
            cargo doc --workspace --no-deps --locked
        } finally {
            if ($null -eq $prevRustdocFlags) {
                Remove-Item Env:RUSTDOCFLAGS -ErrorAction SilentlyContinue
            } else {
                $env:RUSTDOCFLAGS = $prevRustdocFlags
            }
        }
    }

    Invoke-Step "[4/5] cargo test --workspace --locked" {
        cargo test --workspace --locked
    }

    $bashExe = $null
    foreach ($candidate in @(
        "C:\Program Files\Git\bin\bash.exe",
        "C:\Program Files\Git\usr\bin\bash.exe"
    )) {
        if (Test-Path -LiteralPath $candidate) {
            $bashExe = $candidate
            break
        }
    }
    if (-not $bashExe) {
        $cmd = Get-Command bash -ErrorAction SilentlyContinue
        if ($cmd) { $bashExe = $cmd.Source }
    }
    if (-not $bashExe) {
        throw "Could not locate bash (Git Bash) to run .github/scripts/check-dag.sh"
    }

    Invoke-Step "[5/5] check-dag.sh (via $bashExe)" {
        & $bashExe .github/scripts/check-dag.sh
    }

    Write-Host "All SumSync local verification checks passed." -ForegroundColor Green
} finally {
    Pop-Location
}
