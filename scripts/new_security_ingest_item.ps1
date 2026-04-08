param(
    [Parameter(Mandatory = $true)]
    [string]$Title,

    [ValidateSet("article", "report", "advisory", "paper", "payload", "framework")]
    [string]$Kind = "article",

    [string]$Source = "",
    [string]$Author = "",
    [switch]$SkipIndexRefresh
)

$ErrorActionPreference = "Stop"

$workspacePath = Split-Path -Parent $PSScriptRoot
$today = Get-Date -Format "yyyy-MM-dd"

function Normalize-Name {
    param([string]$Value)

    $invalid = [System.IO.Path]::GetInvalidFileNameChars()
    $chars = $Value.ToCharArray() | ForEach-Object {
        if ($invalid -contains $_) { " " } else { $_ }
    }
    $clean = (-join $chars) -replace "\s+", " "
    return $clean.Trim()
}

function Write-Utf8NoBom {
    param(
        [string]$Path,
        [string]$Content
    )

    $encoding = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $encoding)
}

$safeTitle = Normalize-Name $Title

$kindMap = @{
    article = @{
        RawDir = "research/raw-security/articles"
        KbDir = "wiki/KB/Research Notes"
        Hub = "[[Security Research Notes]]"
    }
    report = @{
        RawDir = "research/raw-security/reports"
        KbDir = "wiki/KB/Research Notes"
        Hub = "[[Security Research Notes]]"
    }
    advisory = @{
        RawDir = "research/raw-security/advisories"
        KbDir = "wiki/KB/Research Notes"
        Hub = "[[Security Research Notes]]"
    }
    paper = @{
        RawDir = "research/raw-security/papers"
        KbDir = "wiki/KB/Research Notes"
        Hub = "[[Security Research Notes]]"
    }
    payload = @{
        RawDir = "research/raw-security/payloads"
        KbDir = "wiki/KB/Payload Patterns"
        Hub = "[[Payload Pattern Library]]"
    }
    framework = @{
        RawDir = "research/raw-security/articles"
        KbDir = "wiki/KB/Frameworks"
        Hub = "[[Framework Security Notes]]"
    }
}

$config = $kindMap[$Kind]
$rawDir = Join-Path $workspacePath $config.RawDir
$kbDir = Join-Path $workspacePath $config.KbDir

$rawFileName = "{0} - {1}.md" -f $today, $safeTitle
$kbFileName = "{0}.md" -f $safeTitle

$rawPath = Join-Path $rawDir $rawFileName
$kbPath = Join-Path $kbDir $kbFileName

if (-not (Test-Path -LiteralPath $rawDir)) {
    New-Item -ItemType Directory -Path $rawDir -Force | Out-Null
}

if (-not (Test-Path -LiteralPath $kbDir)) {
    New-Item -ItemType Directory -Path $kbDir -Force | Out-Null
}

if (-not (Test-Path -LiteralPath $rawPath)) {
    $rawContent = @"
# $safeTitle

## Source Metadata

- Kind: $Kind
- Source: $Source
- Author: $Author
- Saved: $today

## Raw Extract

Paste the raw article, notes, or saved excerpts here.

## Images / Evidence

Link supporting screenshots or diagrams here.

## Quick Notes

- Why this matters:
- Primary vulnerability class:
- Immediate AEGIS relevance:
"@
    Write-Utf8NoBom -Path $rawPath -Content $rawContent
}

if (-not (Test-Path -LiteralPath $kbPath)) {
    $rawRelative = $rawPath.Substring($workspacePath.Length + 1).Replace("\", "/")
    $hub = $config.Hub
    if ($Kind -eq "payload") {
        $kbContent = @"
# $safeTitle

**Back to $hub**

---

## Source Metadata

- Source: $Source
- Author: $Author
- Saved date: $today
- Raw note: `$rawRelative`

## Pattern Summary

- Vulnerability class:
- Target surface:
- Preconditions:

## Payload Family

Describe the family, not just one string.

## Expected Signals

- 

## False-Positive Traps

- 

## Useful Variants

- 

## Related

- [[Payload Pattern Library]]
- [[Validation and Triage]]
- [[Web Vulnerability Classes]]
"@
    } elseif ($Kind -eq "framework") {
        $kbContent = @"
# $safeTitle

**Back to $hub**

---

## Source Metadata

- Source: $Source
- Author: $Author
- Saved date: $today
- Raw note: `$rawRelative`

## Framework Summary

- Name:
- Version / branch:

## Relevant Security Behavior

- 

## Common Risk Areas

- 

## Useful Test Ideas

- 

## Related

- [[Framework Security Notes]]
- [[Security Research Notes]]
- [[Web Vulnerability Classes]]
"@
    } else {
        $kbContent = @"
# $safeTitle

**Back to $hub**

---

## Source Metadata

- Source: $Source
- Author: $Author
- Saved date: $today
- Kind: $Kind
- Raw note: `$rawRelative`

## Summary

What does this source teach in plain language?

## Root Cause

- 

## Preconditions

- 

## Signals and Evidence

- 

## AEGIS Relevance

- Hypothesis ideas:
- Validation ideas:
- Memory ideas:

## Related

- [[Security Research Notes]]
- [[Payload Pattern Library]]
- [[Framework Security Notes]]
- [[Web Vulnerability Classes]]
"@
    }

    Write-Utf8NoBom -Path $kbPath -Content $kbContent
}

if (-not $SkipIndexRefresh) {
    & (Join-Path $PSScriptRoot "generate_vault_indexes.ps1") -Workspace $workspacePath
}

Write-Output ("Raw note: " + $rawPath)
Write-Output ("KB note: " + $kbPath)
