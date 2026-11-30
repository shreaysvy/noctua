<#
.SYNOPSIS
    Windows task runner mirroring Makefile targets for Noctua.
.EXAMPLE
    .\tasks.ps1 test
    .\tasks.ps1 verify-audit
#>
param(
    [Parameter(Position = 0)]
    [ValidateSet("up", "down", "sim", "test", "test-all", "demo", "chaos-bad-deploy", "verify-audit", "trap-pack")]
    [string]$Target = "test"
)

$ErrorActionPreference = "Stop"
$RepoRoot = $PSScriptRoot

switch ($Target) {
    "up" {
        Write-Output "Stage 2: kind cluster + Prometheus/Alertmanager + shop manifests not yet implemented."
    }
    "down" {
        Write-Output "Stage 2: kind cluster teardown not yet implemented."
    }
    "sim" {
        Write-Output "Stage 3/4: sim mode not yet implemented."
    }
    "test" {
        Push-Location (Join-Path $RepoRoot "agent")
        try {
            if (Test-Path ".venv\Scripts\python.exe") {
                & .\.venv\Scripts\python.exe -m pytest -v
            } else {
                & uv run pytest -v
            }
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        } finally {
            Pop-Location
        }
    }
    "test-all" {
        Push-Location (Join-Path $RepoRoot "agent")
        try {
            if (Test-Path ".venv\Scripts\python.exe") {
                & .\.venv\Scripts\python.exe -m pytest -o addopts= -v
            } else {
                & uv run pytest -o addopts= -v
            }
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        } finally {
            Pop-Location
        }
    }
    "demo" {
        Push-Location (Join-Path $RepoRoot "agent")
        try {
            $demoAudit = Join-Path $RepoRoot "traces\demo_audit.jsonl"
            if (Test-Path ".venv\Scripts\python.exe") {
                & .\.venv\Scripts\python.exe -m noctua demo --audit-file $demoAudit
                if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
                & .\.venv\Scripts\python.exe -m noctua verify-audit $demoAudit
            } else {
                & uv run python -m noctua demo --audit-file $demoAudit
                if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
                & uv run python -m noctua verify-audit $demoAudit
            }
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        } finally {
            Pop-Location
        }
    }
    "chaos-bad-deploy" {
        Write-Output "Stage 2: chaos/bad_deploy.sh not yet implemented."
    }
    "verify-audit" {
        Push-Location (Join-Path $RepoRoot "agent")
        try {
            $auditPath = Join-Path $RepoRoot "traces\audit.jsonl"
            if (Test-Path ".venv\Scripts\python.exe") {
                & .\.venv\Scripts\python.exe -m noctua verify-audit $auditPath
            } else {
                & uv run python -m noctua verify-audit $auditPath
            }
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        } finally {
            Pop-Location
        }
    }
    "trap-pack" {
        Push-Location (Join-Path $RepoRoot "agent")
        try {
            if (Test-Path ".venv\Scripts\python.exe") {
                & .\.venv\Scripts\python.exe -m noctua trap-pack
            } else {
                & uv run python -m noctua trap-pack
            }
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        } finally {
            Pop-Location
        }
    }
}
