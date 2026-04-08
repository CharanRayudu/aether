param(
    [string]$Workspace = (Get-Location).Path
)

$ErrorActionPreference = "Stop"

$workspacePath = (Resolve-Path $Workspace).Path
$patterns = @(
    "pytest-cache-files-*",
    ".pytest_cache",
    ".tmp_test_runs"
)

foreach ($pattern in $patterns) {
    Get-ChildItem -LiteralPath $workspacePath -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -like $pattern } |
        ForEach-Object {
            try {
                Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction Stop
                Write-Host "Removed $($_.Name)"
            } catch {
                Write-Warning "Skipped $($_.Name): $($_.Exception.Message)"
            }
        }
}
