param(
    [string]$Workspace = (Get-Location).Path
)

$ErrorActionPreference = "Stop"

$workspacePath = (Resolve-Path $Workspace).Path
$wikiPath = Join-Path $workspacePath "wiki"
$generatedPath = Join-Path $wikiPath "generated"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

$excludedSegments = @(
    ".git",
    ".obsidian",
    ".claude",
    ".pytest_cache",
    ".tmp_test_runs",
    "logs",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    ".mypy_cache",
    ".ruff_cache",
    ".cache"
)

$excludedPathPrefixes = @(
    "wiki/research/"
)

function Ensure-Directory {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -ItemType Directory -Path $Path | Out-Null
    }
}

function Get-RelativePath {
    param([string]$Path)
    $workspaceUri = New-Object System.Uri(($workspacePath.TrimEnd("\") + "\"))
    $pathUri = New-Object System.Uri($Path)
    $relative = $workspaceUri.MakeRelativeUri($pathUri).ToString().Replace("\", "/")
    return [System.Uri]::UnescapeDataString($relative)
}

function Test-IncludedFile {
    param([string]$FullPath)
    $relative = Get-RelativePath $FullPath
    foreach ($prefix in $excludedPathPrefixes) {
        if ($relative.StartsWith($prefix)) {
            return $false
        }
    }
    $segments = $relative.Split("/")
    foreach ($segment in $segments) {
        if ($excludedSegments -contains $segment) {
            return $false
        }
        if ($segment -like "pytest-cache-files-*") {
            return $false
        }
    }
    return $true
}

function Get-FilesUnder {
    param(
        [string]$RelativeRoot,
        [switch]$ExcludeGeneratedWiki
    )

    $fullRoot = Join-Path $workspacePath $RelativeRoot
    if (-not (Test-Path -LiteralPath $fullRoot)) {
        return @()
    }

    $files = Get-ChildItem -LiteralPath $fullRoot -Recurse -File |
        Where-Object { Test-IncludedFile $_.FullName } |
        ForEach-Object {
            $relative = Get-RelativePath $_.FullName
            if ($ExcludeGeneratedWiki -and $relative.StartsWith("wiki/generated/")) {
                return
            }
            $ext = if ($_.Extension) { $_.Extension.ToLowerInvariant() } else { "[none]" }
            $isNote = @(".md", ".mdx", ".canvas") -contains $ext
            [PSCustomObject]@{
                RelativePath = $relative
                Extension    = $ext
                FullName     = $_.FullName
                IsNote       = $isNote
            }
        } |
        Where-Object { $_ } |
        Sort-Object RelativePath

    return @($files)
}

function Get-RelativeLinkFromGenerated {
    param([string]$TargetRelativePath)

    $generatedDir = Join-Path $wikiPath "generated"
    $generatedUri = New-Object System.Uri(($generatedDir.TrimEnd("\") + "\"))
    $targetUri = New-Object System.Uri((Join-Path $workspacePath ($TargetRelativePath.Replace("/", "\"))))
    return [System.Uri]::UnescapeDataString($generatedUri.MakeRelativeUri($targetUri).ToString())
}

function Format-ManifestEntry {
    param([object]$File)

    if ($File.IsNote) {
        $relativeLink = Get-RelativeLinkFromGenerated $File.RelativePath
        $label = [System.IO.Path]::GetFileNameWithoutExtension($File.RelativePath.Split("/")[-1])
        return "- [{0}]({1})" -f $label, $relativeLink
    }

    return '- ``{0}``' -f $File.RelativePath
}

function Get-TopLevelGroups {
    param([object[]]$Files, [string]$Prefix)

    $groups = @{}
    foreach ($file in $Files) {
        $rest = $file.RelativePath
        if ($Prefix -and $rest.StartsWith($Prefix)) {
            $rest = $rest.Substring($Prefix.Length)
        }
        $rest = $rest.TrimStart("/")
        if (-not $rest) {
            continue
        }
        $parts = $rest.Split("/")
        $key = if ($parts.Count -gt 1) { $parts[0] } else { "[root]" }
        if (-not $groups.ContainsKey($key)) {
            $groups[$key] = New-Object System.Collections.Generic.List[object]
        }
        $groups[$key].Add($file)
    }

    return $groups.GetEnumerator() | Sort-Object Name
}

function Get-ExtensionSummaryLines {
    param([object[]]$Files, [int]$Limit = 12)

    if (-not $Files -or $Files.Count -eq 0) {
        return @("- none")
    }

    return @(
        $Files |
            Group-Object Extension |
            Sort-Object -Property @{Expression = "Count"; Descending = $true}, @{Expression = "Name"; Descending = $false} |
            Select-Object -First $Limit |
            ForEach-Object { '- ``{0}`` : {1}' -f $_.Name, $_.Count }
    )
}

function Write-Note {
    param(
        [string]$NoteName,
        [string[]]$Lines
    )

    $path = Join-Path $generatedPath $NoteName
    Ensure-Directory (Split-Path -Parent $path)
    [System.IO.File]::WriteAllText($path, ($Lines -join "`r`n"), $utf8NoBom)
}

function Remove-GeneratedNoteIfExists {
    param([string]$NoteName)

    $path = Join-Path $generatedPath $NoteName
    if (Test-Path -LiteralPath $path) {
        Remove-Item -LiteralPath $path -Force
    }
}

function New-ManifestNote {
    param(
        [string]$NoteName,
        [string]$Title,
        [string]$SourceRoot,
        [object[]]$Files,
        [string]$BackLink = "[[File Index]]"
    )

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("# $Title")
    $lines.Add("")
    $lines.Add("**Back to $BackLink**")
    $lines.Add("")
    $lines.Add("---")
    $lines.Add("")
    $lines.Add("## Summary")
    $lines.Add("")
    $lines.Add("- Source root: ``$SourceRoot``")
    $lines.Add("- Indexed files: $($Files.Count)")
    $lines.Add("")
    $lines.Add("## Extension Breakdown")
    $lines.Add("")
    foreach ($line in Get-ExtensionSummaryLines -Files $Files) {
        $lines.Add($line)
    }
    $lines.Add("")
    $lines.Add("## Top-Level Groups")
    $lines.Add("")

    $groups = Get-TopLevelGroups -Files $Files -Prefix $SourceRoot
    if ($groups.Count -eq 0) {
        $lines.Add("- none")
    } else {
        foreach ($group in $groups) {
            $lines.Add(('- ``{0}`` : {1}' -f $group.Name, $group.Value.Count))
        }
    }

    $lines.Add("")
    $lines.Add("## File Manifest")
    $lines.Add("")

    foreach ($group in $groups) {
        $lines.Add("### $($group.Name)")
        $lines.Add("")
        foreach ($file in ($group.Value | Sort-Object RelativePath)) {
            $lines.Add((Format-ManifestEntry $file))
        }
        $lines.Add("")
    }

    if ($groups.Count -eq 0 -and $Files.Count -gt 0) {
        foreach ($file in $Files) {
            $lines.Add((Format-ManifestEntry $file))
        }
        $lines.Add("")
    }

    Write-Note -NoteName $NoteName -Lines $lines
}

Ensure-Directory $generatedPath

$rootFiles = Get-ChildItem -LiteralPath $workspacePath -File |
    Where-Object { Test-IncludedFile $_.FullName } |
    ForEach-Object {
        [PSCustomObject]@{
            RelativePath = Get-RelativePath $_.FullName
            Extension    = if ($_.Extension) { $_.Extension.ToLowerInvariant() } else { "[none]" }
            FullName     = $_.FullName
        }
    } |
    Sort-Object RelativePath

$aegisFiles = Get-FilesUnder -RelativeRoot "aegis"
$testsFiles = Get-FilesUnder -RelativeRoot "tests"
$wikiFiles = Get-FilesUnder -RelativeRoot "wiki" -ExcludeGeneratedWiki
$getStartedFiles = Get-FilesUnder -RelativeRoot "get-started"
$modelFiles = Get-FilesUnder -RelativeRoot "models"
$researchFiles = Get-FilesUnder -RelativeRoot "research"

New-ManifestNote -NoteName "Top Level Files.md" -Title "Top Level Files" -SourceRoot "." -Files $rootFiles
New-ManifestNote -NoteName "AEGIS Package Files.md" -Title "AEGIS Package Files" -SourceRoot "aegis" -Files $aegisFiles
New-ManifestNote -NoteName "Tests Files.md" -Title "Tests Files" -SourceRoot "tests" -Files $testsFiles
New-ManifestNote -NoteName "Wiki Files.md" -Title "Wiki Files" -SourceRoot "wiki" -Files $wikiFiles
if (Test-Path -LiteralPath (Join-Path $workspacePath "get-started")) {
    New-ManifestNote -NoteName "Get Started Files.md" -Title "Get Started Files" -SourceRoot "get-started" -Files $getStartedFiles
} else {
    Remove-GeneratedNoteIfExists -NoteName "Get Started Files.md"
}
if (Test-Path -LiteralPath (Join-Path $workspacePath "models")) {
    New-ManifestNote -NoteName "Models Files.md" -Title "Models Files" -SourceRoot "models" -Files $modelFiles
} else {
    Remove-GeneratedNoteIfExists -NoteName "Models Files.md"
}

$researchLines = New-Object System.Collections.Generic.List[string]
$researchLines.Add("# Research Files")
$researchLines.Add("")
$researchLines.Add("**Back to [[File Index]]**")
$researchLines.Add("")
$researchLines.Add("---")
$researchLines.Add("")
$researchLines.Add("## Summary")
$researchLines.Add("")
$researchLines.Add("- Source root: ``research``")
$researchLines.Add("- Indexed files: $($researchFiles.Count)")
$researchLines.Add("- Repositories indexed: $((Get-ChildItem -LiteralPath (Join-Path $workspacePath 'research') -Directory | Measure-Object).Count)")
$researchLines.Add("")
$researchLines.Add("## Research Repositories")
$researchLines.Add("")
$researchLines.Add("| Repo | Files | Note |")
$researchLines.Add("|---|---:|---|")

$researchRepos = Get-ChildItem -LiteralPath (Join-Path $workspacePath "research") -Directory | Sort-Object Name
$expectedResearchRepoNotes = New-Object System.Collections.Generic.List[string]
foreach ($repo in $researchRepos) {
    $repoRoot = "research/{0}" -f $repo.Name
    $repoFiles = Get-FilesUnder -RelativeRoot $repoRoot
    $noteName = "Research - {0} Files.md" -f $repo.Name
    $expectedResearchRepoNotes.Add($noteName)
    $wikilink = $noteName -replace "\.md$", ""
    $researchLines.Add(('| ``{0}`` | {1} | [[{2}]] |' -f $repo.Name, $repoFiles.Count, $wikilink))
    New-ManifestNote -NoteName $noteName -Title ("Research Repo Files - {0}" -f $repo.Name) -SourceRoot $repoRoot -Files $repoFiles -BackLink "[[Research Files]]"
}

Get-ChildItem -LiteralPath $generatedPath -Filter "Research - * Files.md" -File |
    Where-Object { $expectedResearchRepoNotes -notcontains $_.Name } |
    ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force }

$researchLines.Add("")
$researchLines.Add("## Extension Breakdown")
$researchLines.Add("")
foreach ($line in Get-ExtensionSummaryLines -Files $researchFiles) {
    $researchLines.Add($line)
}
$researchLines.Add("")
Write-Note -NoteName "Research Files.md" -Lines $researchLines

$fileIndexLines = New-Object System.Collections.Generic.List[string]
$fileIndexLines.Add("# File Index")
$fileIndexLines.Add("")
$fileIndexLines.Add("**Back to [[Home]]**")
$fileIndexLines.Add("")
$fileIndexLines.Add("---")
$fileIndexLines.Add("")
$fileIndexLines.Add("## Overview")
$fileIndexLines.Add("")
$fileIndexLines.Add("Generated vault index for the workspace. This note links to exhaustive manifests without modifying raw source material.")
$fileIndexLines.Add("")
$fileIndexLines.Add("## Areas")
$fileIndexLines.Add("")
$fileIndexLines.Add("| Area | Files | Note |")
$fileIndexLines.Add("|---|---:|---|")
$fileIndexLines.Add(("| Top level | {0} | [[Top Level Files]] |" -f @($rootFiles).Count))
$fileIndexLines.Add(("| aegis | {0} | [[AEGIS Package Files]] |" -f @($aegisFiles).Count))
$fileIndexLines.Add(("| tests | {0} | [[Tests Files]] |" -f @($testsFiles).Count))
$fileIndexLines.Add(("| wiki | {0} | [[Wiki Files]] |" -f @($wikiFiles).Count))
$hasGetStarted = Test-Path -LiteralPath (Join-Path $workspacePath "get-started")
$hasModels = Test-Path -LiteralPath (Join-Path $workspacePath "models")
if ($hasGetStarted) {
    $fileIndexLines.Add(("| get-started | {0} | [[Get Started Files]] |" -f @($getStartedFiles).Count))
}
if ($hasModels) {
    $fileIndexLines.Add(("| models | {0} | [[Models Files]] |" -f @($modelFiles).Count))
}
$fileIndexLines.Add(("| research | {0} | [[Research Files]] |" -f @($researchFiles).Count))
$fileIndexLines.Add("")
$fileIndexLines.Add("## Notes")
$fileIndexLines.Add("")
$fileIndexLines.Add("- Cache and tooling folders are excluded from generated indexes.")
$fileIndexLines.Add("- ``wiki/generated`` holds machine-generated manifests.")
$fileIndexLines.Add("- Raw files in ``research/`` are indexed, not modified.")
$fileIndexLines.Add("")
$fileIndexLines.Add("## Related")
$fileIndexLines.Add("")
$fileIndexLines.Add("- [[Research Corpus]]")
$fileIndexLines.Add("- [[Architecture]]")
$fileIndexLines.Add("- [[Tests]]")

[System.IO.File]::WriteAllText((Join-Path $wikiPath "File Index.md"), ($fileIndexLines -join "`r`n"), $utf8NoBom)
