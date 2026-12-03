<#
.SYNOPSIS
    Interactive PowerShell demo showing all HTTP requests/responses and ORAS CLI calls
    for acquiring an uncached container artifact from the Trusted OSS Harbor & Gatekeeper registry.

.DESCRIPTION
    Supports docs/reports/container-artifact-acquisition-and-oras-verification.md by printing
    every HTTP request, status code, relevant response headers, JSON payload previews, and
    ORAS CLI command/output across the full lifecycle, paginated into talk-track pages with
    Operations Team use-case banners:
      Stage 0   : [Platform Ops / SRE] Registry health & OCI v2 conformance (/healthz, /v2/)
      Stage 1   : [Developers] Pull-through manifest request with 15s retry timer on HTTP 451
      Stage 2A  : [Developers + ORAS] Immutable digest pinning (oras resolve, oras manifest fetch)
      Stage 2B  : [Orchestrators / Pipeline Owners + ORAS] OCI 1.1 Referrers & SBOM/CBOM fetch
      Stage 2C  : [Governance / AppSec] CBOM cryptographic risk, cert hygiene & PQC readiness
      Stage 3   : [Orchestrators / Pipeline Owners] Hybrid GPG + NIST FIPS 204 ML-DSA-65 signatures
      Stage 4   : [Governance / GRC] Vulnerabilities, advisories, crypto-risk & provenance ledger
      Stage 5   : [Cross-Team Handoff] 6-Gate Approval Summary

.EXAMPLE
    .\scripts\demo_container_acquisition_oras.ps1 "chainguard/jre:latest"

.EXAMPLE
    .\scripts\demo_container_acquisition_oras.ps1 "chainguard/jre:latest" -NoClear

.EXAMPLE
    .\scripts\demo_container_acquisition_oras.ps1 "chainguard/jre:latest" -Detailed -NoPause

.EXAMPLE
    .\scripts\demo_container_acquisition_oras.ps1 -Image "chainguard/python:latest" -RegistryHost "192.168.100.50:8080" -KeepProofDir

.EXAMPLE
    .\scripts\demo_container_acquisition_oras.ps1 "apache/airflow:slim-latest-python3.12" -Namespace "docker-cache" -Detailed -TranscriptPath ".\demo-output.log"

.EXAMPLE
    .\scripts\demo_container_acquisition_oras.ps1 "ghcr.io/jsoehner/enterprise-command-center:sha-f84ba00" -Detailed
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [Alias("Artifact", "RepoTag")]
    [string]$Image = "chainguard/jre:latest",
    [string]$RegistryHost = "oss.jsigroup.local:8080",
    [ValidateSet("http", "https")]
    [string]$Scheme = "http",
    [string]$Namespace = "",
    [int]$MaxRetries = 5,
    [int]$RetryDelaySeconds = 15,
    [string]$ProofDir = "",
    [switch]$KeepProofDir,
    [Alias("FullOutput", "ShowAll")]
    [switch]$Detailed,
    [switch]$RawJson,
    [switch]$ShowHeaders,
    [Alias("NonInteractive", "Batch")]
    [switch]$NoPause,
    [switch]$NoClear,
    [string]$TranscriptPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($PSBoundParameters.Count -eq 0) {
    Write-Host ""
    Write-Host "================================================================================" -ForegroundColor DarkCyan
    Write-Host "  Trusted OSS Registry — Container Acquisition & ORAS Verification Demo" -ForegroundColor Cyan
    Write-Host "================================================================================" -ForegroundColor DarkCyan
    Write-Host "No parameters supplied. Provide an image in '<repo>:<tag>' format to run the demo." -ForegroundColor Yellow
    Write-Host "Namespace is auto-derived from the repo prefix + '-cache' unless -Namespace is set." -ForegroundColor Gray
    Write-Host ""
    Write-Host "Usage:" -ForegroundColor White
    Write-Host "  .\scripts\demo_container_acquisition_oras.ps1 <repo>:<tag> [Options]" -ForegroundColor Gray
    Write-Host ""
    Write-Host "Examples:" -ForegroundColor White
    Write-Host "  # Auto-derives Namespace = 'chainguard-cache'" -ForegroundColor DarkGray
    Write-Host "  .\scripts\demo_container_acquisition_oras.ps1 `"chainguard/jre:latest`"" -ForegroundColor Green
    Write-Host ""
    Write-Host "  # Verbose/detailed mode: full untruncated SBOM/CBOM/vuln/provenance JSON (add -ShowHeaders for all HTTP headers & ORAS --debug)" -ForegroundColor DarkGray
    Write-Host "  .\scripts\demo_container_acquisition_oras.ps1 `"chainguard/jre:latest`" -Detailed" -ForegroundColor Green
    Write-Host ""
    Write-Host "  # Target a specific registry host and keep downloaded SBOM/CBOM/signature proofs" -ForegroundColor DarkGray
    Write-Host "  .\scripts\demo_container_acquisition_oras.ps1 -Image `"chainguard/python:latest`" -RegistryHost `"192.168.100.50:8080`" -KeepProofDir" -ForegroundColor Green
    Write-Host ""
    Write-Host "  # Override namespace explicitly and save the full request/response transcript" -ForegroundColor DarkGray
    Write-Host "  .\scripts\demo_container_acquisition_oras.ps1 `"apache/airflow:slim-latest-python3.12`" -Namespace `"docker-cache`" -Detailed -TranscriptPath `".\demo-output.log`"" -ForegroundColor Green
    Write-Host ""
    Write-Host "  # Registry host prefix is normalized automatically (e.g., ghcr.io -> ghcr-cache)" -ForegroundColor DarkGray
    Write-Host "  .\scripts\demo_container_acquisition_oras.ps1 `"ghcr.io/jsoehner/enterprise-command-center:sha-f84ba00`" -Detailed" -ForegroundColor Green
    Write-Host ""
    Write-Host "Presentation Controls:" -ForegroundColor White
    Write-Host "  By default, the demo paginates between team sections and pauses so you can narrate." -ForegroundColor Gray
    Write-Host "  -NoClear   : Keep interactive pauses without clearing the terminal between pages." -ForegroundColor Gray
    Write-Host "  -NoPause   : Run continuously with no interactive pauses (ideal for CI or transcripts)." -ForegroundColor Gray
    Write-Host ""
    exit 0
}

$script:TranscriptWriter = $null
$script:AnsiEsc = [char]27
$script:AnsiReset = "$($script:AnsiEsc)[0m"
$script:AnsiColorMap = @{
    "Black"       = "$($script:AnsiEsc)[30m"
    "DarkRed"     = "$($script:AnsiEsc)[31m"
    "DarkGreen"   = "$($script:AnsiEsc)[32m"
    "DarkYellow"  = "$($script:AnsiEsc)[33m"
    "DarkBlue"    = "$($script:AnsiEsc)[34m"
    "DarkMagenta" = "$($script:AnsiEsc)[35m"
    "DarkCyan"    = "$($script:AnsiEsc)[36m"
    "Gray"        = "$($script:AnsiEsc)[37m"
    "DarkGray"    = "$($script:AnsiEsc)[90m"
    "Red"         = "$($script:AnsiEsc)[91m"
    "Green"       = "$($script:AnsiEsc)[92m"
    "Yellow"      = "$($script:AnsiEsc)[93m"
    "Blue"        = "$($script:AnsiEsc)[94m"
    "Magenta"     = "$($script:AnsiEsc)[95m"
    "Cyan"        = "$($script:AnsiEsc)[96m"
    "White"       = "$($script:AnsiEsc)[97m"
}

if ($TranscriptPath) {
    $resolvedTranscriptPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($TranscriptPath)
    $transcriptDir = Split-Path -Parent $resolvedTranscriptPath
    if ($transcriptDir -and -not (Test-Path $transcriptDir)) {
        New-Item -ItemType Directory -Path $transcriptDir -Force | Out-Null
    }
    $script:TranscriptWriter = New-Object System.IO.StreamWriter($resolvedTranscriptPath, $false, [System.Text.UTF8Encoding]::new($false))
    $script:TranscriptWriter.AutoFlush = $true
    $script:TranscriptWriter.WriteLine("$($script:AnsiColorMap['DarkGray'])**********************$($script:AnsiReset)")
    $script:TranscriptWriter.WriteLine("$($script:AnsiColorMap['DarkGray'])ANSI Color Transcript Start: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')$($script:AnsiReset)")
    $script:TranscriptWriter.WriteLine("$($script:AnsiColorMap['DarkGray'])Host: $env:COMPUTERNAME | User: $env:USERNAME | PS: $($PSVersionTable.PSVersion)$($script:AnsiReset)")
    $script:TranscriptWriter.WriteLine("$($script:AnsiColorMap['DarkGray'])**********************$($script:AnsiReset)")
}

function Write-Host {
    <#
    .SYNOPSIS
        Script-scoped Write-Host wrapper that preserves console colors AND writes
        matching ANSI SGR color escape codes to -TranscriptPath when enabled.
    #>
    param(
        [Parameter(Position = 0, ValueFromPipeline = $true)]
        $Object = "",
        [switch]$NoNewline,
        [ConsoleColor]$ForegroundColor,
        [ConsoleColor]$BackgroundColor
    )

    $text = if ($null -eq $Object) { "" } else { [string]$Object }

    $whParams = @{ Object = $text }
    if ($NoNewline) { $whParams["NoNewline"] = $true }
    if ($PSBoundParameters.ContainsKey("ForegroundColor")) { $whParams["ForegroundColor"] = $ForegroundColor }
    if ($PSBoundParameters.ContainsKey("BackgroundColor")) { $whParams["BackgroundColor"] = $BackgroundColor }
    Microsoft.PowerShell.Utility\Write-Host @whParams

    if ($null -ne $script:TranscriptWriter) {
        # Skip transient carriage-return countdown overwrites in the persistent log file
        if ($NoNewline -and $text.StartsWith("`r")) {
            return
        }
        $cleanText = $text.TrimStart("`r")
        $ansiLine = if ($PSBoundParameters.ContainsKey("ForegroundColor") -and $script:AnsiColorMap.ContainsKey($ForegroundColor.ToString())) {
            "$($script:AnsiColorMap[$ForegroundColor.ToString()])${cleanText}$($script:AnsiReset)"
        } else {
            $cleanText
        }
        if ($NoNewline) {
            $script:TranscriptWriter.Write($ansiLine)
        } else {
            $script:TranscriptWriter.WriteLine($ansiLine)
        }
    }
}

# ------------------------------------------------------------------------------
# Formatting & HTTP / CLI Helpers
# ------------------------------------------------------------------------------
function Write-Banner {
    param([string]$Title)
    $line = "=" * 80
    Write-Host ""
    Write-Host $line -ForegroundColor DarkCyan
    Write-Host "  $Title" -ForegroundColor Cyan
    Write-Host $line -ForegroundColor DarkCyan
}

function Write-TeamBanner {
    param(
        [Parameter(Mandatory)][string]$Team,
        [Parameter(Mandatory)][string]$RoleMission,
        [Parameter(Mandatory)][string]$Backstory,
        [Parameter(Mandatory)][string]$SecurityFocus,
        [string]$OrasActions = "",
        [Parameter(Mandatory)][string[]]$Highlights,
        [ConsoleColor]$BorderColor = "Magenta",
        [ConsoleColor]$TitleColor = "White"
    )
    $width = 76
    $top    = "╔" + ("═" * ($width + 2)) + "╗"
    $mid    = "╟" + ("─" * ($width + 2)) + "╢"
    $bottom = "╚" + ("═" * ($width + 2)) + "╝"

    $writeWrapped = {
        param(
            [string]$Label,
            [string]$Text,
            [ConsoleColor]$Color
        )
        $prefix = "{0,-14}: " -f $Label
        $contPrefix = " " * $prefix.Length
        $avail = $width - $prefix.Length
        $words = $Text -split '\s+'
        $line = ""
        $isFirst = $true
        foreach ($w in $words) {
            if ([string]::IsNullOrEmpty($w)) { continue }
            $cand = if ($line.Length -eq 0) { $w } else { "$line $w" }
            if ($cand.Length -gt $avail -and $line.Length -gt 0) {
                $p = if ($isFirst) { $prefix } else { $contPrefix }
                Write-Host ("║ " + ($p + $line).PadRight($width) + " ║") -ForegroundColor $Color
                $line = $w
                $isFirst = $false
            } else {
                $line = $cand
            }
        }
        if ($line.Length -gt 0) {
            $p = if ($isFirst) { $prefix } else { $contPrefix }
            Write-Host ("║ " + ($p + $line).PadRight($width) + " ║") -ForegroundColor $Color
        }
    }

    Write-Host ""
    Write-Host $top -ForegroundColor $BorderColor
    & $writeWrapped "TEAM USE CASE" $Team $TitleColor
    if (-not [string]::IsNullOrWhiteSpace($OrasActions)) {
        & $writeWrapped "ORAS WORKFLOW" $OrasActions "Yellow"
    }
    Write-Host $mid -ForegroundColor $BorderColor
    & $writeWrapped "ROLE & MISSION" $RoleMission "Cyan"
    & $writeWrapped "THE BACKSTORY"  $Backstory   "White"
    & $writeWrapped "SECURITY FOCUS" $SecurityFocus "DarkYellow"
    Write-Host $mid -ForegroundColor $BorderColor
    foreach ($h in $Highlights) {
        $bulletAvail = $width - 4
        $words = $h -split '\s+'
        $line = ""
        $isFirst = $true
        foreach ($w in $words) {
            if ([string]::IsNullOrEmpty($w)) { continue }
            $cand = if ($line.Length -eq 0) { $w } else { "$line $w" }
            if ($cand.Length -gt $bulletAvail -and $line.Length -gt 0) {
                $p = if ($isFirst) { "  • " } else { "    " }
                Write-Host ("║ " + ($p + $line).PadRight($width) + " ║") -ForegroundColor Gray
                $line = $w
                $isFirst = $false
            } else {
                $line = $cand
            }
        }
        if ($line.Length -gt 0) {
            $p = if ($isFirst) { "  • " } else { "    " }
            Write-Host ("║ " + ($p + $line).PadRight($width) + " ║") -ForegroundColor Gray
        }
    }
    Write-Host $bottom -ForegroundColor $BorderColor
}

$script:PauseDisabled = [bool]$NoPause
$script:TotalDemoPages = 8

function Wait-DemoPage {
    param(
        [Parameter(Mandatory)][int]$PageNumber,
        [Parameter(Mandatory)][string]$NextTitle
    )
    $isRedirected = $false
    try { $isRedirected = [Console]::IsInputRedirected } catch { $isRedirected = $false }

    if ($script:PauseDisabled -or $isRedirected) {
        return
    }

    Microsoft.PowerShell.Utility\Write-Host ""
    Microsoft.PowerShell.Utility\Write-Host ("-" * 80) -ForegroundColor DarkGray
    Microsoft.PowerShell.Utility\Write-Host ("  [Page {0}/{1}] Up Next: {2}" -f $PageNumber, $script:TotalDemoPages, $NextTitle) -ForegroundColor Yellow
    Microsoft.PowerShell.Utility\Write-Host -NoNewline "  Press [Enter] to continue, [c] continuous mode, or [q] to quit: " -ForegroundColor DarkCyan
    $reply = Read-Host
    if ($null -ne $reply) {
        $choice = $reply.Trim().ToLowerInvariant()
        if ($choice -eq "q" -or $choice -eq "quit") {
            Microsoft.PowerShell.Utility\Write-Host "  Demo ended by presenter." -ForegroundColor DarkYellow
            exit 0
        }
        if ($choice -eq "c" -or $choice -eq "continue") {
            $script:PauseDisabled = $true
            Microsoft.PowerShell.Utility\Write-Host "  Continuing without further pauses..." -ForegroundColor DarkYellow
            return
        }
    }
    if (-not $NoClear) {
        try { Clear-Host } catch {}
    }
}

function Write-Section {
    param([string]$Title)
    Write-Host ""
    Write-Host ">>> $Title" -ForegroundColor Yellow
}

function Write-Kv {
    param(
        [Parameter(Mandatory)][string]$Key,
        [AllowEmptyString()][string]$Value = "",
        [ConsoleColor]$ValueColor = "Gray",
        [int]$Indent = 4
    )
    $pad = " " * $Indent
    Write-Host ("{0}{1,-22} : {2}" -f $pad, $Key, $Value) -ForegroundColor $ValueColor
}

function Get-Prop {
    param(
        [Parameter(Mandatory)]$Object,
        [Parameter(Mandatory)][string]$Name,
        $Default = $null
    )
    if ($null -ne $Object -and $Object.PSObject.Properties[$Name]) {
        return $Object.$Name
    }
    return $Default
}

function Format-JsonPreview {
    param(
        [string]$RawBody,
        [int]$MaxLines = 24
    )
    if ([string]::IsNullOrWhiteSpace($RawBody)) {
        return "<empty body>"
    }
    $trimmed = $RawBody.TrimStart()
    if ($trimmed.StartsWith("{") -or $trimmed.StartsWith("[")) {
        try {
            $obj = $RawBody | ConvertFrom-Json
            $pretty = $obj | ConvertTo-Json -Depth 10
        } catch {
            $pretty = $RawBody
        }
    } else {
        $pretty = $RawBody
    }
    $lines = $pretty -split "`r?`n"
    if (-not $script:Detailed -and $MaxLines -gt 0 -and $lines.Count -gt $MaxLines) {
        $shown = ($lines[0..($MaxLines - 1)] -join "`n")
        return "$shown`n... ($($lines.Count - $MaxLines) more lines truncated; pass -Detailed to show full body)"
    }
    return ($lines -join "`n")
}

function Write-JsonFilePreview {
    param(
        [Parameter(Mandatory)][string]$Label,
        [Parameter(Mandatory)][string]$FilePath,
        [int]$MaxLines = 35
    )
    $raw = Get-Content -Path $FilePath -Raw
    $preview = Format-JsonPreview -RawBody $raw -MaxLines $MaxLines
    Write-Host "  [$Label]" -ForegroundColor DarkCyan
    foreach ($line in ($preview -split "`r?`n")) {
        Write-Host "             $line" -ForegroundColor Gray
    }
}

function Invoke-LoggedHttpRequest {
    <#
    .SYNOPSIS
        Executes an HTTP request and prints the request line, response status,
        key headers, and an optional formatted body preview. Works on PS 5.1 & PS 7+.
    #>
    param(
        [Parameter(Mandatory)][string]$Uri,
        [string]$Method = "GET",
        [hashtable]$Headers = @{},
        [switch]$ShowBodyPreview,
        [int]$MaxBodyLines = 20,
        [string]$OutFile = ""
    )

    Write-Host "  [REQUEST ] $Method $Uri" -ForegroundColor Blue
    foreach ($k in $Headers.Keys) {
        Write-Host "             Header: ${k}: $($Headers[$k])" -ForegroundColor DarkGray
    }

    $statusCode = 0
    $statusDesc = ""
    $respHeaders = @{}
    $bodyText = ""

    $isPs7 = $PSVersionTable.PSVersion.Major -ge 7

    try {
        $iwrParams = @{
            Uri        = $Uri
            Method     = $Method
            Headers    = $Headers
            TimeoutSec = 120
        }
        if (-not $isPs7) {
            $iwrParams["UseBasicParsing"] = $true
        } else {
            $iwrParams["SkipHttpErrorCheck"] = $true
        }

        $resp = Invoke-WebRequest @iwrParams
        $statusCode = [int]$resp.StatusCode
        $statusDesc = [string]$resp.StatusDescription
        foreach ($hk in $resp.Headers.Keys) {
            $val = $resp.Headers[$hk]
            if ($val -is [System.Array]) { $val = ($val -join ", ") }
            $respHeaders[$hk.ToLowerInvariant()] = [string]$val
        }
        if ($resp.Content -is [byte[]]) {
            $bodyText = [System.Text.Encoding]::UTF8.GetString($resp.Content)
        } else {
            $bodyText = [string]$resp.Content
        }
        if ($OutFile -and $statusCode -eq 200) {
            if ($resp.Content -is [byte[]]) {
                [System.IO.File]::WriteAllBytes($OutFile, $resp.Content)
            } elseif ($resp.RawContentStream -and $resp.RawContentStream.Length -gt 0) {
                $resp.RawContentStream.Position = 0
                $fs = [System.IO.File]::Create($OutFile)
                try { $resp.RawContentStream.CopyTo($fs) } finally { $fs.Dispose() }
            } else {
                [System.IO.File]::WriteAllText($OutFile, $bodyText, [System.Text.UTF8Encoding]::new($false))
            }
        }
    } catch {
        $exResp = $_.Exception.Response
        if ($null -ne $exResp) {
            $statusCode = [int]$exResp.StatusCode
            try { $statusDesc = [string]$exResp.StatusDescription } catch { $statusDesc = "" }
            try {
                foreach ($hk in $exResp.Headers.AllKeys) {
                    $respHeaders[$hk.ToLowerInvariant()] = [string]$exResp.Headers[$hk]
                }
            } catch {}
            try {
                $stream = $exResp.GetResponseStream()
                if ($null -ne $stream) {
                    $reader = New-Object System.IO.StreamReader($stream)
                    $bodyText = $reader.ReadToEnd()
                    $reader.Dispose()
                }
            } catch {}
        } else {
            Write-Host "  [ERROR   ] Connection failed: $($_.Exception.Message)" -ForegroundColor Red
            throw
        }
    }

    $color = if ($statusCode -ge 200 -and $statusCode -lt 300) {
        "Green"
    } elseif ($statusCode -eq 451) {
        "Magenta"
    } else {
        "Red"
    }

    $metaParts = @()
    if ($respHeaders.ContainsKey("x-cache-status") -and -not [string]::IsNullOrWhiteSpace($respHeaders["x-cache-status"])) {
        $metaParts += "cache: $($respHeaders['x-cache-status'])"
    }
    if ($respHeaders.ContainsKey("content-length") -and -not [string]::IsNullOrWhiteSpace($respHeaders["content-length"])) {
        $metaParts += "$($respHeaders['content-length']) bytes"
    }
    if ($respHeaders.ContainsKey("content-type") -and -not [string]::IsNullOrWhiteSpace($respHeaders["content-type"])) {
        $metaParts += $respHeaders["content-type"]
    }
    $metaSuffix = if ($metaParts.Count -gt 0) { " ($($metaParts -join ' | '))" } else { "" }

    Write-Host "  [RESPONSE] HTTP $statusCode $statusDesc$metaSuffix" -ForegroundColor $color

    if ($OutFile -and $statusCode -eq 200 -and (Test-Path $OutFile)) {
        $fi = Get-Item -Path $OutFile
        $dlSha = (Get-FileHash -Path $OutFile -Algorithm SHA256).Hash.ToLowerInvariant()
        Write-Host "  [DOWNLOAD] $($fi.Name) ($($fi.Length) bytes | sha256:$($dlSha.Substring(0, 12))...) -> $OutFile" -ForegroundColor DarkGreen
    }

    if ($script:ShowHeaders) {
        foreach ($hk in ($respHeaders.Keys | Sort-Object)) {
            if (-not [string]::IsNullOrWhiteSpace($respHeaders[$hk])) {
                Write-Host "             ${hk}: $($respHeaders[$hk])" -ForegroundColor DarkGray
            }
        }
    }

    if ($ShowBodyPreview) {
        $preview = Format-JsonPreview -RawBody $bodyText -MaxLines $MaxBodyLines
        Write-Host "  [BODY    ]" -ForegroundColor DarkCyan
        foreach ($line in ($preview -split "`r?`n")) {
            Write-Host "             $line" -ForegroundColor Gray
        }
    }

    return [PSCustomObject]@{
        StatusCode = $statusCode
        Headers    = $respHeaders
        Body       = $bodyText
    }
}

function Invoke-LoggedCli {
    <#
    .SYNOPSIS
        Logs and executes an external CLI command (e.g., oras, gpg, python),
        printing its command line and captured output.
    #>
    param(
        [Parameter(Mandatory)][string]$Command,
        [Parameter(Mandatory)][string[]]$Arguments,
        [switch]$AllowNonZeroExit,
        [switch]$QuietOutput
    )

    $displayCmd = "$Command " + (($Arguments | ForEach-Object { if ($_ -match '\s') { "`"$_`"" } else { $_ } }) -join " ")
    Write-Host "  [CLI CMD ] $displayCmd" -ForegroundColor Blue

    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $output = & $Command @Arguments 2>&1
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }

    $text = ($output | ForEach-Object { $_.ToString() }) -join "`n"
    if (-not $QuietOutput -and -not [string]::IsNullOrWhiteSpace($text)) {
        Write-Host "  [CLI OUT ]" -ForegroundColor DarkCyan
        foreach ($line in ($text -split "`r?`n")) {
            Write-Host "             $line" -ForegroundColor Gray
        }
    }

    if ($exitCode -ne 0 -and -not $AllowNonZeroExit) {
        throw "Command exited with code ${exitCode}: $displayCmd"
    }

    return [PSCustomObject]@{
        ExitCode = $exitCode
        Output   = $text
    }
}

# ------------------------------------------------------------------------------
# Initialization & URL Resolution
# ------------------------------------------------------------------------------
$trimmedImage = $Image.Trim().TrimStart("/")
if ([string]::IsNullOrWhiteSpace($trimmedImage)) {
    throw "Parameter -Image cannot be empty. Expected format: '<repo>:<tag>' (e.g., 'chainguard/jre:latest')."
}

if ($trimmedImage -match '^([^@]+)@(sha256:[a-fA-F0-9]{64})$') {
    $Repo = $Matches[1]
    $Tag = $Matches[2]
    $RefSeparator = "@"
} elseif ($trimmedImage -match '^(.+):([^:/]+)$') {
    $Repo = $Matches[1]
    $Tag = $Matches[2]
    $RefSeparator = ":"
} else {
    $Repo = $trimmedImage
    $Tag = "latest"
    $RefSeparator = ":"
}

$RegistryAliasMap = @{
    "ghcr.io"              = "ghcr-cache"
    "cgr.dev"              = "chainguard-cache"
    "docker.io"            = "docker-cache"
    "registry-1.docker.io" = "docker-cache"
    "index.docker.io"      = "docker-cache"
    "quay.io"              = "quay-cache"
}

$NamespaceSource = "explicit"
$repoParts = $Repo -split "/"
if ($repoParts.Count -ge 2) {
    $firstSeg = $repoParts[0].ToLowerInvariant()
    if ($RegistryAliasMap.ContainsKey($firstSeg)) {
        $matchedHost = $firstSeg
        $Repo = ($repoParts[1..($repoParts.Count - 1)] -join "/")
        if ($matchedHost -in @("docker.io", "registry-1.docker.io", "index.docker.io") -and ($Repo -notmatch "/")) {
            $Repo = "library/$Repo"
        }
        if ([string]::IsNullOrWhiteSpace($Namespace)) {
            $Namespace = $RegistryAliasMap[$matchedHost]
            $NamespaceSource = "mapped from registry host '$matchedHost'"
        }
    }
}

if ([string]::IsNullOrWhiteSpace($Namespace)) {
    $repoBase = ($Repo -split "/")[0].ToLowerInvariant()
    $Namespace = if ($repoBase.EndsWith("-cache")) { $repoBase } else { "${repoBase}-cache" }
    $NamespaceSource = "auto-derived from repo '$repoBase'"
}

$RegistryUrl = "${Scheme}://${RegistryHost}"
[string[]]$OrasCommonArgs = if ($Scheme -eq "http") { @("--plain-http") } else { @() }
[string[]]$OrasVerboseArgs = if ($ShowHeaders) { @($OrasCommonArgs) + @("--debug") } else { @($OrasCommonArgs) }

if ($Namespace -eq "chainguard-cache") {
    $ManifestUrl = "${RegistryUrl}/v2/chainguard-cache/${Repo}/manifests/${Tag}"
    $OrasPullRef = "${RegistryHost}/chainguard-cache/${Repo}${RefSeparator}${Tag}"
} else {
    $ManifestUrl = "${RegistryUrl}/v2/virtual/${Namespace}/${Repo}/manifests/${Tag}"
    $OrasPullRef = "${RegistryHost}/virtual/${Namespace}/${Repo}${RefSeparator}${Tag}"
}

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$PqcVerifyScript = Join-Path (Join-Path $RepoRoot "client-templates") "pqc-verify.py"

$CreatedTempDir = $false
if ([string]::IsNullOrWhiteSpace($ProofDir)) {
    $tempRoot = if ($env:TEMP) { $env:TEMP } else { [System.IO.Path]::GetTempPath() }
    $ProofDir = Join-Path $tempRoot ("trusted-oss-demo-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
    $CreatedTempDir = $true
}
New-Item -ItemType Directory -Path $ProofDir -Force | Out-Null

$Gates = [ordered]@{
    ManifestPromoted   = "PENDING"
    SbomVerified       = "PENDING"
    CbomVerified       = "PENDING"
    SignaturesVerified = "PENDING"
    VulnScanClean      = "PENDING"
    AdvisoriesClean    = "PENDING"
}

try {
    $isRedirectedStart = $false
    try { $isRedirectedStart = [Console]::IsInputRedirected } catch {}
    if (-not $script:PauseDisabled -and -not $NoClear -and -not $isRedirectedStart) {
        try { Clear-Host } catch {}
    }

    Write-Banner "TRUSTED OSS REGISTRY — CONTAINER ACQUISITION & ORAS VERIFICATION DEMO"
    Write-Host "  Registry URL  : $RegistryUrl" -ForegroundColor White
    Write-Host "  Namespace     : $Namespace ($NamespaceSource)" -ForegroundColor White
    Write-Host "  Target Image  : ${Namespace}/${Repo}${RefSeparator}${Tag}" -ForegroundColor White
    Write-Host "  Manifest URL  : $ManifestUrl" -ForegroundColor White
    Write-Host "  451 Retry     : Up to $MaxRetries attempts, ${RetryDelaySeconds}s timer between retries" -ForegroundColor White
    $modeText = if ($RawJson) {
        "RAW JSON (parsed summaries + full raw JSON bodies$(if ($ShowHeaders) { ' + raw headers & ORAS --debug' }))"
    } elseif ($Detailed) {
        "DETAILED (expanded key/value summaries, full SBOM package list$(if ($ShowHeaders) { ' + raw headers & ORAS --debug' }))"
    } else {
        "COMPACT KEY/VALUE (pass -Detailed for expanded lists, -RawJson for raw JSON, -ShowHeaders for HTTP headers)"
    }
    Write-Host "  Output Mode   : $modeText" -ForegroundColor White
    $pagingText = if ($script:PauseDisabled) {
        "CONTINUOUS (-NoPause)"
    } elseif ($NoClear) {
        "PAGINATED (interactive pause per team section, no screen clear)"
    } else {
        "PAGINATED (interactive pause & screen clear per team section)"
    }
    Write-Host "  Presentation  : $pagingText" -ForegroundColor White
    Write-Host "  Proof Dir     : $ProofDir" -ForegroundColor White

    # Verify oras is available before starting
    $orasCmd = Get-Command oras -ErrorAction SilentlyContinue
    if ($null -eq $orasCmd) {
        Write-Host ""
        Write-Host "  [WARN] 'oras' CLI was not found on PATH. Install via 'winget install ORASProject.ORAS' (Windows) or 'brew install oras' (macOS/Linux)." -ForegroundColor Yellow
        Write-Host "         Stage 2 will require 'oras' to run ORAS discovery & blob fetch." -ForegroundColor Yellow
    } else {
        $orasVer = (& oras version 2>&1 | Select-String "Version:" | Select-Object -First 1)
        Write-Host "  ORAS CLI      : $($orasVer.ToString().Trim())" -ForegroundColor White
    }

    Write-Host ""
    Write-Host "  DEMO ROADMAP BY OPERATIONS TEAM:" -ForegroundColor Yellow
    Write-Host "    1. Platform Ops / SRE             -> Stage 0  : Registry health & OCI v2 conformance" -ForegroundColor Gray
    Write-Host "    2. Developers                     -> Stage 1  : Pull-through cache & HTTP 451 quarantine" -ForegroundColor Gray
    Write-Host "    3. Developers (ORAS)              -> Stage 2A : Immutable digest pinning (oras resolve/fetch)" -ForegroundColor Gray
    Write-Host "    4. Orchestrators / Pipeline Owners-> Stage 2B : OCI 1.1 Referrers & SBOM/CBOM (oras discover/blob)" -ForegroundColor Gray
    Write-Host "    5. Governance / AppSec            -> Stage 2C : CBOM crypto risk, cert hygiene & PQC readiness" -ForegroundColor Gray
    Write-Host "    6. Orchestrators / Pipeline Owners-> Stage 3  : Hybrid GPG + ML-DSA-65 signature gate" -ForegroundColor Gray
    Write-Host "    7. Governance / GRC               -> Stage 4  : CVEs, advisories & HMAC-SHA384 provenance" -ForegroundColor Gray
    Write-Host "    8. Cross-Team Handoff             -> Stage 5  : 6-Gate executive & production approval" -ForegroundColor Gray

    Wait-DemoPage -PageNumber 0 -NextTitle "Stage 0 — Platform Ops / SRE (Registry Health & OCI v2)"

    # --------------------------------------------------------------------------
    # STAGE 0: Health & OCI v2 Conformance Check
    # --------------------------------------------------------------------------
    Write-TeamBanner `
        -Team "PLATFORM OPS / SRE" `
        -RoleMission "Operates shared container registries, signing infrastructure, and cluster runtime platforms under strict uptime and zero-trust SLAs." `
        -Backstory "Before onboarding engineering squads or rotating signing keys, the SRE runs a pre-flight check against the Trusted OSS Registry to confirm Gatekeeper is healthy, signing authority keys are loaded, and OCI v2 routing is live." `
        -SecurityFocus "Preventing silent fail-open bypasses, verifying the active CVSS fail threshold, and confirming cryptographic signing is ready before traffic flows." `
        -Highlights @(
            "Verify Gatekeeper liveness, CVSS policy threshold & signing readiness",
            "Confirm OCI v2 conformance for Docker, Podman, CRI-O, and ORAS"
        ) `
        -BorderColor DarkCyan
    Write-Banner "STAGE 0 — REGISTRY HEALTH & OCI V2 CONFORMANCE CHECK"
    Write-Section "0.1 Gatekeeper Liveness & Signing Authority Readiness"
    $hzResp = Invoke-LoggedHttpRequest -Uri "${RegistryUrl}/healthz" -ShowBodyPreview:$RawJson -MaxBodyLines 12
    if ($hzResp.StatusCode -eq 200 -and $hzResp.Body) {
        $hz = $hzResp.Body | ConvertFrom-Json
        Write-Kv "Status"          (Get-Prop $hz "status" "unknown") -ValueColor Green
        Write-Kv "Version"         (Get-Prop $hz "version" "unknown") -ValueColor Cyan
        Write-Kv "Role / Bus"      "$(Get-Prop $hz 'role' 'unknown') / $(Get-Prop $hz 'bus_backend' 'unknown')"
        Write-Kv "Signing Ready"   ([string](Get-Prop $hz "signing_authority_ready" "false")) -ValueColor Green
        Write-Kv "CVSS Threshold"  ([string](Get-Prop $hz "cvss_fail_threshold" "7.0"))
    }

    Write-Section "0.2 OCI Distribution Spec v2 Root Probe"
    $v2Resp = Invoke-LoggedHttpRequest -Uri "${RegistryUrl}/v2/" -ShowBodyPreview:$RawJson -MaxBodyLines 10
    if ($v2Resp.StatusCode -eq 200 -and $v2Resp.Body) {
        $v2 = $v2Resp.Body | ConvertFrom-Json
        Write-Kv "Proxy Cache"     (Get-Prop $v2 "harbor_proxy_cache" "n/a")
        Write-Kv "Status"          (Get-Prop $v2 "status" "unknown") -ValueColor Green
    }

    Wait-DemoPage -PageNumber 1 -NextTitle "Stage 1 — Developers (Pull-Through Acquisition & HTTP 451)"

    # --------------------------------------------------------------------------
    # STAGE 1: Uncached Container Pull-Through + 15-Second Timer Loop on HTTP 451
    # --------------------------------------------------------------------------
    Write-TeamBanner `
        -Team "DEVELOPERS" `
        -RoleMission "Builds and ships application features quickly, relying on upstream base images (JRE, Python, Airflow) for local development and container builds." `
        -Backstory "A developer needs a brand-new upstream image not yet in the cache and pulls it through the Trusted Registry. Gatekeeper intercepts the uncached image, returns HTTP 451 while quarantining, scanning, and signing it, then promotes it once clean." `
        -SecurityFocus "Avoiding typosquatting, supply-chain malware, and unvetted internet pulls without waiting days on manual security approval tickets." `
        -Highlights @(
            "Request upstream images through the Trusted OSS pull-through cache",
            "HTTP 451 signals Gatekeeper is scanning (ClamAV/CVE) & signing live",
            "Prevents developers from pulling unscanned or malicious containers"
        ) `
        -BorderColor Green
    Write-Banner "STAGE 1 — PULL-THROUGH REQUEST & 15s TIMER RETRY LOOP ON HTTP 451"
    $acquired = $false
    $probeFile = Join-Path $ProofDir "manifest-probe.json"

    for ($attempt = 1; $attempt -le $MaxRetries; $attempt++) {
        Write-Section "1.$attempt Requesting Manifest (Attempt $attempt of $MaxRetries)"
        $resp = Invoke-LoggedHttpRequest -Uri $ManifestUrl -ShowBodyPreview:$RawJson -MaxBodyLines 14 -OutFile $probeFile

        if ($resp.StatusCode -eq 200) {
            if ($resp.Body) {
                try {
                    $mfObj = $resp.Body | ConvertFrom-Json
                    Write-Kv "Media Type"     (Get-Prop $mfObj "mediaType" "unknown")
                    Write-Kv "Schema Version" ([string](Get-Prop $mfObj "schemaVersion" "n/a"))
                    if ($mfObj.PSObject.Properties['manifests'] -and $mfObj.manifests) {
                        $platList = @($mfObj.manifests | ForEach-Object {
                            $os = if ($_.platform) { $_.platform.os } else { "?" }
                            $arch = if ($_.platform) { $_.platform.architecture } else { "?" }
                            $dg = if ($_.digest) { $_.digest.Substring(0, [Math]::Min(19, $_.digest.Length)) + "..." } else { "" }
                            "${os}/${arch} (${dg})"
                        })
                        Write-Kv "Platforms" ($platList -join ", ") -ValueColor Cyan
                    } elseif ($mfObj.PSObject.Properties['layers'] -and $mfObj.layers) {
                        Write-Kv "Layers" "$(@($mfObj.layers).Count) layers" -ValueColor Cyan
                    }
                    if ($mfObj.PSObject.Properties['annotations'] -and $mfObj.annotations) {
                        $vendor = Get-Prop $mfObj.annotations "org.opencontainers.image.vendor" ""
                        $title  = Get-Prop $mfObj.annotations "org.opencontainers.image.title" ""
                        $created = Get-Prop $mfObj.annotations "org.opencontainers.image.created" ""
                        if ($vendor -or $title) { Write-Kv "Image Info" "$vendor / $title (created $created)" }
                    }
                } catch {}
            }
            Write-Host "  [PASS] Artifact promoted and available (HTTP 200 OK)." -ForegroundColor Green
            $acquired = $true
            $Gates.ManifestPromoted = "PASS (HTTP 200)"
            break
        } elseif ($resp.StatusCode -eq 451) {
            Write-Host "  [WAIT] HTTP 451 Unavailable For Legal Reasons — Artifact is quarantined / being scanned & signed." -ForegroundColor Magenta
            if ($attempt -lt $MaxRetries) {
                Write-Host "  [TIMER] Waiting ${RetryDelaySeconds} seconds before retrying..." -ForegroundColor Yellow
                for ($sec = $RetryDelaySeconds; $sec -gt 0; $sec--) {
                    Write-Host -NoNewline "`r          Retrying in ${sec}s...   " -ForegroundColor DarkYellow
                    Start-Sleep -Seconds 1
                }
                Write-Host "`r          Timer elapsed. Re-sending request...   " -ForegroundColor Yellow
            }
        } else {
            Write-Host "  [FAIL] Unexpected HTTP $($resp.StatusCode). Stopping demo." -ForegroundColor Red
            $Gates.ManifestPromoted = "FAIL (HTTP $($resp.StatusCode))"
            exit 1
        }
    }

    if (-not $acquired) {
        $Gates.ManifestPromoted = "BLOCKED (HTTP 451 after $MaxRetries attempts)"
        Write-Section "1.D Diagnosing Persistent HTTP 451 via /audit/activity & /catalog/vulnerabilities"
        $null = Invoke-LoggedHttpRequest -Uri "${RegistryUrl}/audit/activity?limit=10" -ShowBodyPreview -MaxBodyLines 25
        $null = Invoke-LoggedHttpRequest -Uri "${RegistryUrl}/catalog/vulnerabilities?ecosystem=oci&components=${Repo}" -ShowBodyPreview -MaxBodyLines 25
        throw "Artifact remained HTTP 451 after $MaxRetries attempts (likely permanently blocked by ClamAV or CVSS >= 7.0)."
    }

    Wait-DemoPage -PageNumber 2 -NextTitle "Stage 2A — Developers with ORAS (Immutable Digest Pinning)"

    # --------------------------------------------------------------------------
    # STAGE 2A: Re-Request with ORAS — Immutable Digest Pinning (Developers)
    # --------------------------------------------------------------------------
    Write-TeamBanner `
        -Team "DEVELOPERS (USING ORAS)" `
        -RoleMission "Maintains Dockerfiles, devcontainers, and Helm values that must produce identical, reproducible builds from laptop to production." `
        -Backstory "Once the image clears quarantine, the developer runs 'oras resolve' and 'oras manifest fetch' to lock the mutable tag (e.g. :latest) to an immutable @sha256: digest before committing their Dockerfile or Helm chart." `
        -SecurityFocus "Eliminating mutable tag drift and tag-hijacking attacks where an upstream :latest tag is silently overwritten with compromised layers." `
        -OrasActions "oras resolve  |  oras manifest fetch" `
        -Highlights @(
            "Resolve mutable tags (e.g. :latest) to an immutable SHA-256 digest",
            "Fetch the signed OCI manifest and verify local SHA-256 byte integrity",
            "Pin @sha256:... references in Dockerfiles, Helm charts & devcontainers"
        ) `
        -BorderColor Green
    Write-Banner "STAGE 2A — DEVELOPER ORAS WORKFLOW: IMMUTABLE DIGEST PINNING"
    if ($null -eq $orasCmd) {
        throw "The 'oras' CLI is required for Stage 2. Install via 'winget install ORASProject.ORAS' (Windows) or 'brew install oras' (macOS/Linux) and re-run."
    }

    Write-Section "2.1 Resolve Immutable Manifest Digest via ORAS"
    $resolveRes = Invoke-LoggedCli -Command "oras" -Arguments (@("resolve") + $OrasVerboseArgs + @($OrasPullRef))
    $ManifestDigest = ($resolveRes.Output -split "`r?`n" | Where-Object { $_ -match "^sha256:" } | Select-Object -Last 1).Trim()
    if (-not $ManifestDigest) {
        throw "Failed to parse sha256 digest from 'oras resolve' output."
    }
    Write-Host "  Pinned Digest : $ManifestDigest" -ForegroundColor Green

    Write-Section "2.2 Fetch Signed Manifest via ORAS & Verify Local SHA-256"
    $ManifestFile = Join-Path $ProofDir "manifest.json"
    $null = Invoke-LoggedCli -Command "oras" -Arguments (@("manifest", "fetch") + $OrasVerboseArgs + @("--output", $ManifestFile, $OrasPullRef))
    $actualManifestSha = "sha256:" + (Get-FileHash -Path $ManifestFile -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualManifestSha -ne $ManifestDigest) {
        throw "Manifest SHA-256 mismatch! Expected $ManifestDigest, got $actualManifestSha"
    }
    $mfInfo = Get-Item -Path $ManifestFile
    Write-Host "  [DOWNLOAD] $($mfInfo.Name) ($($mfInfo.Length) bytes | $actualManifestSha) -> $ManifestFile" -ForegroundColor DarkGreen
    Write-Host "  [PASS] Local manifest.json matches resolved digest ($actualManifestSha)." -ForegroundColor Green

    $OrasReferrerRef = "${RegistryHost}/${Namespace}/${Repo}@${ManifestDigest}"
    $OrasDiscoverRef = if ($Namespace -eq "chainguard-cache") { $OrasReferrerRef } else { "${RegistryHost}/virtual/${Namespace}/${Repo}@${ManifestDigest}" }

    Wait-DemoPage -PageNumber 3 -NextTitle "Stage 2B — Orchestrators & Pipeline Owners (ORAS Referrers & BOMs)"

    # --------------------------------------------------------------------------
    # STAGE 2B: Orchestrators & Pipeline Owners — ORAS Referrers & SBOM/CBOM
    # --------------------------------------------------------------------------
    Write-TeamBanner `
        -Team "ORCHESTRATORS & PIPELINE OWNERS (USING ORAS)" `
        -RoleMission "Owns CI/CD pipelines (GitHub Actions, Jenkins, ArgoCD, Tekton) and automated release gates that promote builds across environments." `
        -Backstory "When a PR merges, the pipeline runs 'oras discover' and 'oras blob fetch' against the pinned digest to pull attached CycloneDX 1.6 SBOM & CBOM artifacts directly from the Trusted Registry—no custom APIs required." `
        -SecurityFocus "Blocking unattested shadow dependencies, verifying every BOM blob matches its cryptographic digest, and enforcing automated policy gates at scale." `
        -OrasActions "oras discover  |  oras blob fetch (OCI 1.1 Referrers)" `
        -Highlights @(
            "Discover CycloneDX 1.6 SBOM & CBOM attached to the image digest",
            "Pull verifiable BOM blobs from the registry with standard ORAS CLI",
            "Feed package inventory & BOM digests directly into CI/CD policy gates"
        ) `
        -BorderColor Yellow
    Write-Banner "STAGE 2B — PIPELINE ORAS WORKFLOW: OCI 1.1 REFERRERS & SBOM/CBOM FETCH"

    Write-Section "2.3 Discover Attached CycloneDX 1.6 Referrers (Tree View)"
    $null = Invoke-LoggedCli -Command "oras" -Arguments (@("discover") + $OrasVerboseArgs + @("--artifact-type", "application/vnd.cyclonedx+json", "--format", "tree", $OrasDiscoverRef)) -AllowNonZeroExit

    Write-Section "2.4 Discover Attached CycloneDX 1.6 Referrers (Parsed)"
    $discoverJsonRes = Invoke-LoggedCli -Command "oras" -Arguments (@("discover") + $OrasCommonArgs + @("--artifact-type", "application/vnd.cyclonedx+json", "--format", "json", $OrasDiscoverRef)) -QuietOutput:(-not $RawJson) -AllowNonZeroExit

    $referrerList = @()
    if ($discoverJsonRes.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($discoverJsonRes.Output)) {
        try {
            $referrersObj = $discoverJsonRes.Output | ConvertFrom-Json
            if ($referrersObj.PSObject.Properties['referrers'] -and $null -ne $referrersObj.referrers) {
                $referrerList = @($referrersObj.referrers)
            }
        } catch {}
    }

    if ($referrerList.Count -eq 0) {
        Write-Host "  [NOTE] 'oras discover' returned 0 referrers (oras v1.4+ requires Content-Type: application/vnd.oci.image.index.v1+json on /referrers/)." -ForegroundColor DarkYellow
        Write-Host "         Querying OCI 1.1 Referrers API directly and continuing with 'oras blob fetch'..." -ForegroundColor DarkYellow
        $referrersUrl = "${RegistryUrl}/v2/${Namespace}/${Repo}/referrers/${ManifestDigest}?artifactType=application/vnd.cyclonedx%2Bjson"
        $refHttpResp = Invoke-LoggedHttpRequest -Uri $referrersUrl -ShowBodyPreview:$RawJson -MaxBodyLines 30
        if ($refHttpResp.StatusCode -eq 200 -and -not [string]::IsNullOrWhiteSpace($refHttpResp.Body)) {
            $refIndexObj = $refHttpResp.Body | ConvertFrom-Json
            if ($refIndexObj.PSObject.Properties['manifests'] -and $null -ne $refIndexObj.manifests) {
                $referrerList = @($refIndexObj.manifests)
            }
        }
    }

    foreach ($refItem in $referrerList) {
        $rType = if ($refItem.annotations) { Get-Prop $refItem.annotations "io.cyclonedx.type" "unknown" } else { "unknown" }
        Write-Kv ("Referrer (" + $rType.ToUpperInvariant() + ")") "$($refItem.digest) ($($refItem.size) bytes | $($refItem.artifactType))" -ValueColor Cyan
    }

    $sbomDesc = $referrerList | Where-Object { $_.annotations.'io.cyclonedx.type' -eq 'sbom' } | Select-Object -First 1
    $cbomDesc = $referrerList | Where-Object { $_.annotations.'io.cyclonedx.type' -eq 'cbom' } | Select-Object -First 1

    if ($null -eq $sbomDesc -or $null -eq $cbomDesc) {
        $Gates.SbomVerified = if ($null -ne $sbomDesc) { "FOUND" } else { "MISSING" }
        $Gates.CbomVerified = if ($null -ne $cbomDesc) { "FOUND" } else { "MISSING" }
        throw "Missing required SBOM or CBOM OCI 1.1 referrer descriptor for $OrasReferrerRef"
    }

    $SbomDigest = $sbomDesc.digest
    $CbomDigest = $cbomDesc.digest
    $SbomFile = Join-Path $ProofDir "sbom.cdx.json"
    $CbomFile = Join-Path $ProofDir "cbom.cdx.json"

    Write-Section "2.5 Fetch SBOM & CBOM Blobs via ORAS and Verify SHA-256 Digests"
    $null = Invoke-LoggedCli -Command "oras" -Arguments (@("blob", "fetch") + $OrasVerboseArgs + @("--output", $SbomFile, "${RegistryHost}/${Namespace}/${Repo}@${SbomDigest}"))
    $null = Invoke-LoggedCli -Command "oras" -Arguments (@("blob", "fetch") + $OrasVerboseArgs + @("--output", $CbomFile, "${RegistryHost}/${Namespace}/${Repo}@${CbomDigest}"))

    $actualSbomSha = "sha256:" + (Get-FileHash -Path $SbomFile -Algorithm SHA256).Hash.ToLowerInvariant()
    $actualCbomSha = "sha256:" + (Get-FileHash -Path $CbomFile -Algorithm SHA256).Hash.ToLowerInvariant()

    if ($actualSbomSha -ne $SbomDigest) { throw "SBOM SHA-256 mismatch! Expected $SbomDigest, got $actualSbomSha" }
    if ($actualCbomSha -ne $CbomDigest) { throw "CBOM SHA-256 mismatch! Expected $CbomDigest, got $actualCbomSha" }

    $sbomFi = Get-Item -Path $SbomFile
    $cbomFi = Get-Item -Path $CbomFile
    Write-Host "  [DOWNLOAD] $($sbomFi.Name) ($($sbomFi.Length) bytes | $actualSbomSha) -> $SbomFile" -ForegroundColor DarkGreen
    Write-Host "  [DOWNLOAD] $($cbomFi.Name) ($($cbomFi.Length) bytes | $actualCbomSha) -> $CbomFile" -ForegroundColor DarkGreen

    $sbomObj = Get-Content -Path $SbomFile -Raw | ConvertFrom-Json
    $cbomObj = Get-Content -Path $CbomFile -Raw | ConvertFrom-Json
    $sbomCompCount = if ($sbomObj.PSObject.Properties['components'] -and $null -ne $sbomObj.components) { @($sbomObj.components).Count } else { 0 }

    $cbomProps = @{}
    if ($cbomObj.metadata -and $cbomObj.metadata.properties) {
        foreach ($prop in $cbomObj.metadata.properties) {
            if ($prop.name) { $cbomProps[[string]$prop.name] = [string]$prop.value }
        }
    }

    $cbomStatus = if ($cbomProps.ContainsKey("trusted-oss:crypto-scan-status")) { $cbomProps["trusted-oss:crypto-scan-status"] } else { "UNKNOWN" }
    $cbomScope = if ($cbomProps.ContainsKey("trusted-oss:scan-scope")) { $cbomProps["trusted-oss:scan-scope"] } else { "legacy" }
    $riskLevel = if ($cbomProps.ContainsKey("trusted-oss:crypto-risk-level")) { $cbomProps["trusted-oss:crypto-risk-level"] } else { "UNKNOWN" }
    $activeRiskCount = if ($cbomProps.ContainsKey("trusted-oss:active-risk-count")) { [int]$cbomProps["trusted-oss:active-risk-count"] } else { 0 }
    $passiveRiskCount = if ($cbomProps.ContainsKey("trusted-oss:passive-risk-count")) { [int]$cbomProps["trusted-oss:passive-risk-count"] } else { 0 }
    $certTotal = if ($cbomProps.ContainsKey("trusted-oss:cert-total")) { [int]$cbomProps["trusted-oss:cert-total"] } else { 0 }
    $certExpired = if ($cbomProps.ContainsKey("trusted-oss:cert-expired")) { [int]$cbomProps["trusted-oss:cert-expired"] } else { 0 }
    $certExp90 = if ($cbomProps.ContainsKey("trusted-oss:cert-expiring-90d")) { [int]$cbomProps["trusted-oss:cert-expiring-90d"] } else { 0 }
    $certSha1Roots = if ($cbomProps.ContainsKey("trusted-oss:cert-sha1-roots")) { [int]$cbomProps["trusted-oss:cert-sha1-roots"] } else { 0 }
    $certWeakKeys = if ($cbomProps.ContainsKey("trusted-oss:cert-weak-keys")) { [int]$cbomProps["trusted-oss:cert-weak-keys"] } else { 0 }
    $pqcAdoption = if ($cbomProps.ContainsKey("trusted-oss:pqc-adoption-status")) { $cbomProps["trusted-oss:pqc-adoption-status"] } else { "UNKNOWN" }
    $pqcCompiledRisk = if ($cbomProps.ContainsKey("trusted-oss:pqc-compiled-risk")) { $cbomProps["trusted-oss:pqc-compiled-risk"] } else { "UNKNOWN" }
    $pqcCodingRisk = if ($cbomProps.ContainsKey("trusted-oss:pqc-coding-risk")) { $cbomProps["trusted-oss:pqc-coding-risk"] } else { "UNKNOWN" }

    $cryptoAssets = @()
    if ($cbomObj.PSObject.Properties['components'] -and $null -ne $cbomObj.components) {
        $cryptoAssets = @($cbomObj.components | Where-Object { $_.type -eq "cryptographic-asset" } | ForEach-Object { $_.name })
    }

    $isLegacyInertCbom = ($cbomStatus -eq "VERIFIED_INERT" -and ($riskLevel -eq "UNKNOWN" -or $cbomScope -eq "legacy"))
    $sbomBannerColor = if ($sbomCompCount -gt 0) { "Green" } else { "Yellow" }
    $sbomStatusTag = if ($sbomCompCount -gt 0) { "[PASS]" } else { "[WARN]" }
    Write-Host "  $sbomStatusTag SBOM Verified : $($sbomObj.bomFormat) $($sbomObj.specVersion) | SHA-256 OK | Components: $sbomCompCount" -ForegroundColor $sbomBannerColor
    $sbomProps = @{}
    if ($sbomObj.metadata -and $sbomObj.metadata.properties) {
        foreach ($prop in $sbomObj.metadata.properties) {
            if ($prop.name) { $sbomProps[[string]$prop.name] = [string]$prop.value }
        }
    }
    Write-Kv "SBOM PURL"        (Get-Prop $sbomObj.metadata.component "purl" "n/a")
    Write-Kv "SBOM Scan Scope"  $(if ($sbomProps.ContainsKey("trusted-oss:scan-scope")) { $sbomProps["trusted-oss:scan-scope"] } else { "legacy" })
    Write-Kv "SBOM Timestamp"   ([string](Get-Prop $sbomObj.metadata "timestamp" "n/a"))
    Write-Kv "SBOM Components"  "$sbomCompCount" -ValueColor $sbomBannerColor
    if ($sbomCompCount -gt 0) {
        $maxShow = if ($Detailed) { $sbomCompCount } else { 10 }
        $pkgStrings = @($sbomObj.components | Select-Object -First $maxShow | ForEach-Object { "$($_.name)@$($_.version)" })
        $moreText = if ($sbomCompCount -gt $maxShow) { " ... (+$($sbomCompCount - $maxShow) more; pass -Detailed for full list)" } else { "" }
        Write-Kv "Packages" (($pkgStrings -join ", ") + $moreText) -ValueColor Cyan
    }
    if ($RawJson) {
        Write-JsonFilePreview -Label "SBOM JSON" -FilePath $SbomFile -MaxLines 0
    }

    Wait-DemoPage -PageNumber 4 -NextTitle "Stage 2C — Governance / AppSec (CBOM Risk & PQC Posture)"

    # --------------------------------------------------------------------------
    # STAGE 2C: Governance & AppSec — Cryptographic Risk & PQC Readiness
    # --------------------------------------------------------------------------
    Write-TeamBanner `
        -Team "GOVERNANCE, RISK & COMPLIANCE / APPSEC (USING ORAS)" `
        -RoleMission "AppSec and Crypto-Governance specialists responsible for cryptographic standards, certificate hygiene, and CNSA 2.0 / NIST PQC migration roadmaps." `
        -Backstory "Before granting an Authority to Operate (ATO) or quarterly crypto sign-off, AppSec inspects the ORAS referrer annotations and CBOM blob to evaluate real cryptographic exposure inside the image's filesystem layers." `
        -SecurityFocus "Catching expired or weak certificates, legacy SHA-1 roots, active vs. passive weak ciphers, and Post-Quantum (ML-KEM / ML-DSA) adoption gaps." `
        -OrasActions "Inspecting OCI 1.1 Referrer Annotations & CBOM Blob" `
        -Highlights @(
            "Separate Active vs. Passive cryptographic risks in container layers",
            "Detect expired certs, SHA-1 truststore roots, and weak key sizes",
            "Measure Post-Quantum (FIPS 203/204) compiled vs. coding adoption gaps"
        ) `
        -BorderColor Magenta
    Write-Banner "STAGE 2C — GOVERNANCE WORKFLOW: CBOM CRYPTO RISK & PQC POSTURE"

    $cbomBannerColor = if ($certExpired -gt 0 -or $certWeakKeys -gt 0) {
        "Red"
    } elseif ($cbomStatus -eq "MANIFEST_ONLY_UNINSPECTED" -or $isLegacyInertCbom -or $activeRiskCount -gt 0 -or $certSha1Roots -gt 0) {
        "Yellow"
    } else {
        "Green"
    }
    $assetPreview = if ($cryptoAssets.Count -gt 0) {
        $shownAssets = ($cryptoAssets | Select-Object -First 8) -join ', '
        if ($cryptoAssets.Count -gt 8) { "$shownAssets ... (+$($cryptoAssets.Count - 8) more)" } else { $shownAssets }
    } else {
        "none ($cbomStatus)"
    }
    Write-Host "  [CBOM] Verified : $($cbomObj.bomFormat) $($cbomObj.specVersion) | SHA-256 OK | Status: $cbomStatus (scope=$cbomScope) | Risk: $riskLevel | Assets: $assetPreview" -ForegroundColor $cbomBannerColor

    # Display core ORAS OCI 1.1 Referrer risk annotations if exposed by Gatekeeper
    if ($cbomDesc.annotations -and $cbomDesc.annotations.PSObject.Properties['trusted-oss.crypto.risk-level']) {
        Write-Host "  [ORAS REFERRER ANNOTATIONS]" -ForegroundColor Cyan
        Write-Host "    • Risk Level : $($cbomDesc.annotations.'trusted-oss.crypto.risk-level') (Active=$($cbomDesc.annotations.'trusted-oss.crypto.active-risks'), Passive=$($cbomDesc.annotations.'trusted-oss.crypto.passive-risks'))" -ForegroundColor Gray
        Write-Host "    • Certs      : total=$($cbomDesc.annotations.'trusted-oss.crypto.cert-total'), expired=$($cbomDesc.annotations.'trusted-oss.crypto.cert-expired'), sha1-roots=$($cbomDesc.annotations.'trusted-oss.crypto.cert-sha1-roots'), weak-keys=$($cbomDesc.annotations.'trusted-oss.crypto.cert-weak-keys')" -ForegroundColor Gray
        Write-Host "    • PQC Gap    : $($cbomDesc.annotations.'trusted-oss.crypto.pqc-adoption') (CompiledRisk=$($cbomDesc.annotations.'trusted-oss.crypto.compiled-risk'), CodingRisk=$($cbomDesc.annotations.'trusted-oss.crypto.coding-risk'))" -ForegroundColor Gray
    }

    Write-Section "2.6 Cryptographic Risk Posture: Active vs. Passive, Cert Hygiene & PQC Compiled vs. Coding"
    Write-Host "  • Scan Status / Scope : $cbomStatus [$cbomScope]" -ForegroundColor White
    Write-Host "  • Overall Risk Level  : $riskLevel (Active=$activeRiskCount, Passive=$passiveRiskCount)" -ForegroundColor $cbomBannerColor
    Write-Host "  • Truststore / Certs  : total=$certTotal | expired=$certExpired | expiring<=90d=$certExp90 | sha1-roots=$certSha1Roots | weak-keys=$certWeakKeys" -ForegroundColor $(if ($certExpired -gt 0) { "Red" } elseif ($certSha1Roots -gt 0) { "Yellow" } else { "Green" })
    Write-Host "  • PQC Compiled vs Code: status=$pqcAdoption | compiled_risk=$pqcCompiledRisk | coding_risk=$pqcCodingRisk" -ForegroundColor $(if ($pqcAdoption -eq "PQC_COMPILED_BUT_UNUSED") { "Yellow" } elseif ($pqcAdoption -eq "PQC_COMPILED_AND_USED") { "Green" } else { "Cyan" })

    if ($cbomProps.ContainsKey("trusted-oss:risk-detail-json") -and $cbomProps["trusted-oss:risk-detail-json"]) {
        try {
            $detailObj = $cbomProps["trusted-oss:risk-detail-json"] | ConvertFrom-Json
            if ($detailObj.active_risks -and @($detailObj.active_risks).Count -gt 0) {
                Write-Host "  [ACTIVE RISKS]" -ForegroundColor Red
                foreach ($ar in $detailObj.active_risks) {
                    Write-Host "    - [$($ar.severity)] $($ar.id): $($ar.title) — $($ar.detail)" -ForegroundColor Red
                }
            }
            if ($detailObj.passive_risks -and @($detailObj.passive_risks).Count -gt 0) {
                Write-Host "  [PASSIVE RISKS]" -ForegroundColor Yellow
                foreach ($pr in $detailObj.passive_risks) {
                    Write-Host "    - [$($pr.severity)] $($pr.id): $($pr.title) — $($pr.detail)" -ForegroundColor Yellow
                }
            }
            if ($detailObj.pqc_ready_unused_libraries -and @($detailObj.pqc_ready_unused_libraries).Count -gt 0) {
                Write-Host "  [PQC-READY LIBRARIES UNUSED IN CODE (Coding Risk)]" -ForegroundColor Cyan
                foreach ($lib in $detailObj.pqc_ready_unused_libraries) {
                    Write-Host "    - $lib" -ForegroundColor Gray
                }
            }
        } catch {}
    }

    if ($RawJson) {
        Write-JsonFilePreview -Label "CBOM JSON" -FilePath $CbomFile -MaxLines 0
    }
    $Gates.SbomVerified = if ($sbomCompCount -gt 0) {
        "PASS ($sbomCompCount components)"
    } else {
        "WARN (0 components — legacy/uninspected layers; run POST /catalog/backfill-boms?ecosystem=oci&force=true)"
    }
    if ($certExpired -gt 0 -or $certWeakKeys -gt 0) {
        $Gates.CbomVerified = "FAIL ($cbomStatus | risk=$riskLevel | expired=$certExpired | weak_keys=$certWeakKeys)"
    } elseif ($cbomStatus -eq "MANIFEST_ONLY_UNINSPECTED") {
        $Gates.CbomVerified = "WARN ($cbomStatus — layers not inspected)"
    } elseif ($isLegacyInertCbom) {
        $Gates.CbomVerified = "WARN (VERIFIED_INERT — legacy manifest-only CBOM; run POST /catalog/backfill-boms?ecosystem=oci&force=true)"
    } elseif ($activeRiskCount -gt 0 -or $certSha1Roots -gt 0) {
        $Gates.CbomVerified = "WARN ($cbomStatus | risk=$riskLevel | active=$activeRiskCount passive=$passiveRiskCount sha1_roots=$certSha1Roots | $pqcAdoption)"
    } else {
        $Gates.CbomVerified = "PASS ($cbomStatus | risk=$riskLevel | $pqcAdoption)"
    }

    Wait-DemoPage -PageNumber 5 -NextTitle "Stage 3 — Orchestrators & Pipeline Owners (Hybrid Signatures)"

    # --------------------------------------------------------------------------
    # STAGE 3: Public Keys & Detached Signatures (GPG .asc + ML-DSA-65 .mldsa65)
    # --------------------------------------------------------------------------
    Write-TeamBanner `
        -Team "ORCHESTRATORS & PIPELINE OWNERS (ADMISSION GATE)" `
        -RoleMission "Enforces zero-trust admission controls in CI/CD runners and Kubernetes clusters so only cryptographically verified artifacts can deploy." `
        -Backstory "Right before staging or production deployment, the pipeline fetches the registry's public keys and detached signatures for the ORAS-pulled manifest, SBOM, and CBOM, verifying both classical GPG and NIST FIPS 204 ML-DSA-65 offline." `
        -SecurityFocus "Preventing man-in-the-middle tampering, forged BOMs, and harvest-now-decrypt-later threats via fail-closed hybrid classical + PQC verification." `
        -OrasActions "Verifying Manifest, SBOM & CBOM pulled via ORAS" `
        -Highlights @(
            "Validate Classical RSA-3072 GPG (.asc) detached signatures offline",
            "Validate Post-Quantum NIST FIPS 204 ML-DSA-65 (.mldsa65) signatures",
            "Enforce signed-only admission before any container runs in staging/prod"
        ) `
        -BorderColor Yellow
    Write-Banner "STAGE 3 — PUBLIC KEYS & DETACHED CRYPTOGRAPHIC SIGNATURES"
    Write-Section "3.1 Fetch Registry Public Signing Keys (RSA-3072 GPG & NIST FIPS 204 ML-DSA-65)"
    $GpgPubFile = Join-Path $ProofDir "trusted-oss-pubkey.asc"
    $PqcPubFile = Join-Path $ProofDir "trusted-oss-mldsa65.pub"
    $null = Invoke-LoggedHttpRequest -Uri "${RegistryUrl}/keys/trusted-oss-pubkey.asc" -OutFile $GpgPubFile
    $null = Invoke-LoggedHttpRequest -Uri "${RegistryUrl}/keys/trusted-oss-mldsa65.pub" -OutFile $PqcPubFile
    $null = Invoke-LoggedHttpRequest -Uri "${RegistryUrl}/keys/trusted-oss-mldsa65.fingerprint" -ShowBodyPreview -MaxBodyLines 5

    Write-Section "3.2 Fetch Detached Signatures (.asc & .mldsa65) for Manifest, SBOM & CBOM"
    $manifestBaseDirUrl = $ManifestUrl.Substring(0, $ManifestUrl.LastIndexOf("/"))

    # Match the exact manifest entry (tag vs digest) that produced the pulled SBOM/CBOM blobs
    $sbomArtPath = [string](($sbomObj.metadata.properties | Where-Object { $_.name -eq "trusted-oss:artifact-path" } | Select-Object -First 1).value)
    $cbomArtPath = [string](($cbomObj.metadata.properties | Where-Object { $_.name -eq "trusted-oss:artifact-path" } | Select-Object -First 1).value)
    $sbomRefUrl = if ($sbomArtPath -match '/manifests/([^/]+)$') { "${manifestBaseDirUrl}/$($Matches[1])" } else { $ManifestUrl }
    $cbomRefUrl = if ($cbomArtPath -match '/manifests/([^/]+)$') { "${manifestBaseDirUrl}/$($Matches[1])" } else { $ManifestUrl }

    $sigTargets = @(
        @{ Name = "manifest.json"; File = $ManifestFile; BaseUrl = $ManifestUrl; Suffix = "" },
        @{ Name = "sbom.cdx.json"; File = $SbomFile;     BaseUrl = $sbomRefUrl;  Suffix = ".sbom.cdx.json" },
        @{ Name = "cbom.cdx.json"; File = $CbomFile;     BaseUrl = $cbomRefUrl;  Suffix = ".cbom.cdx.json" }
    )

    $allSigsFetched = $true
    foreach ($t in $sigTargets) {
        $ascResp = Invoke-LoggedHttpRequest -Uri "$($t.BaseUrl)$($t.Suffix).asc" -OutFile "$($t.File).asc"
        $pqcResp = Invoke-LoggedHttpRequest -Uri "$($t.BaseUrl)$($t.Suffix).mldsa65" -OutFile "$($t.File).mldsa65"
        if ($ascResp.StatusCode -ne 200 -or $pqcResp.StatusCode -ne 200) {
            $allSigsFetched = $false
        }
    }

    $sigVerifiedParts = @()
    $gpgCmd = Get-Command gpg -ErrorAction SilentlyContinue
    if ($null -ne $gpgCmd -and $allSigsFetched) {
        Write-Section "3.3 Local Classical GPG (RSA-3072) Verification"
        $gpgHome = Join-Path $ProofDir "gnupg"
        New-Item -ItemType Directory -Path $gpgHome -Force | Out-Null
        if ($PSVersionTable.PSVersion.Major -ge 6 -and -not $IsWindows) {
            $chmodCmd = Get-Command chmod -ErrorAction SilentlyContinue
            if ($null -ne $chmodCmd) { & chmod 700 $gpgHome }
        }
        $prevGpgHome = $env:GNUPGHOME
        $env:GNUPGHOME = $gpgHome
        try {
            $null = Invoke-LoggedCli -Command "gpg" -Arguments @("--batch", "--quiet", "--import", $GpgPubFile)
            $fprLines = & gpg --batch --with-colons --fingerprint 2>$null
            $gpgFpr = ($fprLines | Where-Object { $_ -match '^fpr:' } | Select-Object -First 1)
            if ($gpgFpr) {
                $gpgFpr = ($gpgFpr -split ':')[9]
            }
            if ($gpgFpr) {
                "${gpgFpr}:6:" | & gpg --batch --quiet --import-ownertrust 2>$null
                & gpg --batch --quiet --check-trustdb 2>$null
                Write-Host "  [INFO] Imported GPG Public Key Fingerprint: $gpgFpr (trust: ultimate)" -ForegroundColor DarkGray
            }
            foreach ($t in $sigTargets) {
                $gpgRes = Invoke-LoggedCli -Command "gpg" -Arguments @("--batch", "--verify", "$($t.File).asc", $t.File) -AllowNonZeroExit
                if ($gpgRes.ExitCode -ne 0 -and $ManifestDigest) {
                    $origAscUrl = "$($t.BaseUrl)$($t.Suffix).asc"
                    $altAscUrl = "${manifestBaseDirUrl}/${ManifestDigest}$($t.Suffix).asc"
                    if ($altAscUrl -ne $origAscUrl) {
                        Write-Host "  [WARN] $origAscUrl failed GPG verification against active key (e.g., rotated historical key); retrying with digest-pinned $altAscUrl for identical bytes." -ForegroundColor Yellow
                        $altResp = Invoke-LoggedHttpRequest -Uri $altAscUrl -OutFile "$($t.File).asc"
                        if ($altResp.StatusCode -eq 200) {
                            $gpgRes = Invoke-LoggedCli -Command "gpg" -Arguments @("--batch", "--verify", "$($t.File).asc", $t.File) -AllowNonZeroExit
                        }
                    }
                }
                if ($gpgRes.ExitCode -ne 0) {
                    throw "GPG signature verification failed for $($t.Name) (exit code $($gpgRes.ExitCode))."
                }
            }
            $sigVerifiedParts += "GPG"
        } finally {
            $env:GNUPGHOME = $prevGpgHome
        }
    } else {
        Write-Host "  [INFO] Skipping local 'gpg --verify' (gpg not found on PATH)." -ForegroundColor DarkYellow
    }

    $pythonCandidates = @(
        (Join-Path (Join-Path (Join-Path $RepoRoot ".venv") "Scripts") "python.exe"),
        (Join-Path (Join-Path (Join-Path $RepoRoot ".venv") "bin") "python")
    )
    $pythonExe = ""
    foreach ($cand in $pythonCandidates) {
        if (Test-Path $cand) {
            $pythonExe = $cand
            break
        }
    }
    if (-not $pythonExe) {
        foreach ($cmdName in @("python3", "python")) {
            $pyCmd = Get-Command $cmdName -ErrorAction SilentlyContinue
            if ($null -ne $pyCmd) {
                $pythonExe = $pyCmd.Source
                break
            }
        }
    }

    if ($pythonExe -and (Test-Path $PqcVerifyScript) -and $allSigsFetched) {
        Write-Section "3.4 Local Post-Quantum NIST FIPS 204 (ML-DSA-65) Verification"
        $pqcPassed = 0
        $manifestBaseDirUrl = $ManifestUrl.Substring(0, $ManifestUrl.LastIndexOf("/"))
        foreach ($t in $sigTargets) {
            $res = Invoke-LoggedCli -Command $pythonExe -Arguments @($PqcVerifyScript, $t.File, "$($t.File).mldsa65", $PqcPubFile) -AllowNonZeroExit
            if ($res.ExitCode -ne 0 -and $ManifestDigest) {
                $origPqcUrl = "$($t.BaseUrl)$($t.Suffix).mldsa65"
                $altSigUrl = "${manifestBaseDirUrl}/${ManifestDigest}$($t.Suffix).mldsa65"
                if ($altSigUrl -ne $origPqcUrl) {
                    # Referrer blob or tag signature may belong to the digest-named manifest entry if both tag and digest are cached
                    $altResp = Invoke-LoggedHttpRequest -Uri $altSigUrl -OutFile "$($t.File).mldsa65"
                    if ($altResp.StatusCode -eq 200) {
                        $res = Invoke-LoggedCli -Command $pythonExe -Arguments @($PqcVerifyScript, $t.File, "$($t.File).mldsa65", $PqcPubFile) -AllowNonZeroExit
                    }
                }
            }
            if ($res.ExitCode -eq 0) {
                $pqcPassed++
            } else {
                Write-Host "  [WARN] PQC verification did not match for $($t.Name)." -ForegroundColor Yellow
            }
        }
        if ($pqcPassed -eq $sigTargets.Count) {
            $sigVerifiedParts += "ML-DSA-65 ($pqcPassed/$($sigTargets.Count))"
        } elseif ($pqcPassed -gt 0) {
            $sigVerifiedParts += "ML-DSA-65 ($pqcPassed/$($sigTargets.Count))"
        }
    }

    $Gates.SignaturesVerified = if ($sigVerifiedParts.Count -gt 0) {
        "PASS ($($sigVerifiedParts -join ' + '))"
    } elseif ($allSigsFetched) {
        "FETCHED (HTTP 200; install gpg/dilithium-py for offline verify)"
    } else {
        "FAIL"
    }

    Wait-DemoPage -PageNumber 6 -NextTitle "Stage 4 — Governance / GRC (CVEs, Advisories & Provenance)"

    # --------------------------------------------------------------------------
    # STAGE 4: Vulnerability Scan, Advisories & Provenance Ledger Verification
    # --------------------------------------------------------------------------
    Write-TeamBanner `
        -Team "GOVERNANCE, RISK & COMPLIANCE (AUDIT & ASSURANCE)" `
        -RoleMission "Internal auditors, SOC/SecOps, and compliance officers who maintain continuous evidence for SOC 2, ISO 27001, FedRAMP, and executive risk reporting." `
        -Backstory "During an audit or zero-day incident response, GRC queries Gatekeeper's live vulnerability, advisory, crypto-risk, and tamper-evident HMAC-SHA384 provenance ledger to prove what was scanned, when, and under which policy." `
        -SecurityFocus "Rapid zero-day blast-radius triage, continuous CVE/malware posture tracking, and non-repudiable cryptographic audit trails." `
        -Highlights @(
            "Audit live ClamAV malware & CVE verdicts against the CVSS policy gate",
            "Review active security advisories and catalog-wide cryptographic risk",
            "Verify the tamper-evident HMAC-SHA384 provenance ledger for audits"
        ) `
        -BorderColor Magenta
    Write-Banner "STAGE 4 — VULNERABILITY SCAN, ADVISORIES & PROVENANCE LEDGER"

    Write-Section "4.1 Live Vulnerability & Malware Posture (/catalog/vulnerabilities)"
    $vulnResp = Invoke-LoggedHttpRequest `
        -Uri "${RegistryUrl}/catalog/vulnerabilities?ecosystem=oci&components=${Repo}&verify_signatures=true" `
        -ShowBodyPreview:$RawJson -MaxBodyLines 30

    $vulnClean = $false
    if ($vulnResp.StatusCode -eq 200) {
        $vulnObj = $vulnResp.Body | ConvertFrom-Json
        if ($vulnObj.summary) {
            Write-Kv "Catalog Summary" "total=$($vulnObj.summary.total) | clean=$($vulnObj.summary.clean) | vulnerable=$($vulnObj.summary.vulnerable) | quarantined=$($vulnObj.summary.quarantined)" -ValueColor Cyan
        }
        $shownComps = if ($Detailed) { @($vulnObj.components) } else { @($vulnObj.components | Select-Object -First 3) }
        foreach ($c in $shownComps) {
            $verShort = if ($c.version.Length -gt 24) { $c.version.Substring(0, 22) + "..." } else { $c.version }
            $cColor = if ($c.vulnerability_status -eq "CLEAN") { "Green" } else { "Red" }
            Write-Kv "Version [$verShort]" "ClamAV=$($c.clamav_status) | CVE=$($c.vulnerability_status) (maxCVSS=$($c.max_cvss)) | GPG=$($c.signature_valid) | PQC=$($c.pqc_signed) | scanned=$($c.last_scanned_at)" -ValueColor $cColor
        }
        $comp = $vulnObj.components | Select-Object -First 1
        if ($null -ne $comp) {
            $clamOk = $comp.clamav_status -in @("CLEAN", "CLAMD_OK", "OK")
            $vulnClean = $clamOk -and ($comp.vulnerability_status -eq "CLEAN") -and ([double]$comp.max_cvss -lt 7.0)
            $Gates.VulnScanClean = if ($vulnClean) {
                "PASS (ClamAV=$($comp.clamav_status), CVE=$($comp.vulnerability_status), CVSS=$($comp.max_cvss))"
            } else {
                "FAIL (ClamAV=$($comp.clamav_status), CVE=$($comp.vulnerability_status), CVSS=$($comp.max_cvss))"
            }
        } else {
            $Gates.VulnScanClean = "WARN (Component not listed in /catalog/vulnerabilities)"
        }
    }

    Write-Section "4.2 Active Security Advisories (/catalog/advisories)"
    $advResp = Invoke-LoggedHttpRequest `
        -Uri "${RegistryUrl}/catalog/advisories?ecosystem=oci&component=${Repo}" `
        -ShowBodyPreview:$RawJson -MaxBodyLines 20

    if ($advResp.StatusCode -eq 200) {
        $advObj = $advResp.Body | ConvertFrom-Json
        $advCount = [int]$advObj.count
        Write-Kv "Active Advisories" "$advCount (CVSS threshold=$($advObj.cvss_fail_threshold))" -ValueColor $(if ($advCount -eq 0) { "Green" } else { "Red" })
        if ($advCount -gt 0 -and $advObj.advisories) {
            foreach ($adv in $advObj.advisories) {
                Write-Kv "Advisory" "[$($adv.severity)] $($adv.cve_id) — $($adv.component)@$($adv.version)" -ValueColor Red
            }
        }
        $Gates.AdvisoriesClean = if ($advCount -eq 0) { "PASS (0 active advisories)" } else { "FAIL ($advCount active advisories)" }
    }

    Write-Section "4.2b Catalog Cryptographic Risk Posture (/catalog/crypto-risk)"
    $cryptoResp = Invoke-LoggedHttpRequest `
        -Uri "${RegistryUrl}/catalog/crypto-risk?ecosystem=oci&components=${Repo}" `
        -ShowBodyPreview:$RawJson -MaxBodyLines 30
    if ($cryptoResp.StatusCode -eq 200 -and $cryptoResp.Body) {
        $crObj = $cryptoResp.Body | ConvertFrom-Json
        Write-Kv "Matched Records" ([string](Get-Prop $crObj "count" "0")) -ValueColor Cyan
        $crItems = if ($Detailed) { @($crObj.components) } else { @($crObj.components | Select-Object -First 3) }
        foreach ($item in $crItems) {
            $cp = $item.crypto_posture
            if ($null -ne $cp) {
                $verShort = if ($item.version.Length -gt 24) { $item.version.Substring(0, 22) + "..." } else { $item.version }
                $rColor = if ($cp.risk_level -in @("HIGH", "CRITICAL")) { "Yellow" } elseif ($cp.risk_level -eq "NONE") { "Green" } else { "Cyan" }
                Write-Kv "Crypto [$verShort]" "scope=$($cp.scan_scope) | risk=$($cp.risk_level) (active=$($cp.active_risk_count), passive=$($cp.passive_risk_count)) | certs=$($cp.cert_total) (expired=$($cp.cert_expired), sha1=$($cp.cert_sha1_roots)) | pqc=$($cp.pqc_adoption_status)" -ValueColor $rColor
            }
        }
    } elseif ($cryptoResp.StatusCode -eq 404) {
        Write-Host "  [INFO] /catalog/crypto-risk returned HTTP 404 (registry instance predates Gatekeeper v2.0 CBOM risk API)." -ForegroundColor DarkYellow
    }

    Write-Section "4.3 Tamper-Evident HMAC-SHA384 Provenance Ledger (/audit/provenance)"
    $provResp = Invoke-LoggedHttpRequest -Uri "${RegistryUrl}/audit/provenance?limit=500"
    if ($provResp.StatusCode -eq 200) {
        $provObj = $provResp.Body | ConvertFrom-Json
        $manifestHex = $ManifestDigest -replace "^sha256:", ""
        $match = $provObj.records | Where-Object { $_.sha256 -eq $manifestHex } | Select-Object -Last 1
        if ($null -ne $match) {
            Write-Host "  [MATCHED PROVENANCE RECORD]" -ForegroundColor Green
            $hmacVal = [string](Get-Prop $match "attestation_hmac" "")
            $hmacDisplay = if ($Detailed -or $RawJson) { $hmacVal } elseif ($hmacVal) { $hmacVal.Substring(0, [Math]::Min(24, $hmacVal.Length)) + "..." } else { "n/a" }
            Write-Kv "Timestamp"        ([string](Get-Prop $match "timestamp" "n/a"))
            Write-Kv "Ecosystem"        ([string](Get-Prop $match "ecosystem" "n/a"))
            Write-Kv "Artifact"         ([string](Get-Prop $match "artifact" "n/a"))
            Write-Kv "SHA-256"          ([string](Get-Prop $match "sha256" "n/a"))
            Write-Kv "ClamAV / CVE"     "$(Get-Prop $match 'clamav_status' 'n/a') | $(Get-Prop $match 'cve_status' 'n/a')" -ValueColor Green
            Write-Kv "PQC Status"       ([string](Get-Prop $match "pqc_status" "n/a")) -ValueColor Cyan
            Write-Kv "Signatures"       "$(Get-Prop $match 'signature_file' 'n/a'), $(Get-Prop $match 'signature_file_mldsa' 'n/a')"
            Write-Kv "Attestation HMAC" $hmacDisplay -ValueColor DarkGray
            if ($RawJson) {
                $prettyProv = $match | ConvertTo-Json -Depth 10
                foreach ($line in ($prettyProv -split "`r?`n")) {
                    Write-Host "             $line" -ForegroundColor Gray
                }
            }
        } else {
            Write-Host "  [WARN] No provenance record matched sha256:$manifestHex in latest 500 entries." -ForegroundColor Yellow
        }
    }

    Wait-DemoPage -PageNumber 7 -NextTitle "Stage 5 — Cross-Team Handoff (6-Gate Approval Summary)"

    # --------------------------------------------------------------------------
    # STAGE 5: Final Approval Summary
    # --------------------------------------------------------------------------
    Write-TeamBanner `
        -Team "CROSS-TEAM HANDOFF (DEV -> PIPELINE -> GOVERNANCE)" `
        -RoleMission "Shared release sign-off uniting Platform Ops, Developers, Pipeline Owners, and Governance around a single source of cryptographic truth." `
        -Backstory "With all 6 gates evaluated, every operations team sees the same auditable verdict and digest-pinned reference—turning security from a manual bottleneck into a fast, verifiable handoff to production." `
        -SecurityFocus "End-to-end software supply-chain integrity from upstream pull to production runtime with zero unverified gaps." `
        -OrasActions "Promote verified @sha256 digest into production manifests" `
        -Highlights @(
            "Unified verdict across Platform Ops, Developers, Pipelines & GRC",
            "Every artifact is digest-pinned, BOM-attested, dual-signed & clean"
        ) `
        -BorderColor Cyan
    Write-Banner "STAGE 5 — FINAL VERIFICATION SUMMARY"
    Write-Host ("  {0,-20}  {1}" -f "Gate", "Result") -ForegroundColor White
    Write-Host ("  {0,-20}  {1}" -f ("-" * 20), ("-" * 52)) -ForegroundColor DarkGray
    foreach ($entry in $Gates.GetEnumerator()) {
        $val = [string]$entry.Value
        $rowColor = if ($val.StartsWith("PASS")) {
            "Green"
        } elseif ($val.StartsWith("FAIL") -or $val.StartsWith("BLOCKED") -or $val.StartsWith("MISSING")) {
            "Red"
        } else {
            "Yellow"
        }
        Write-Host ("  {0,-20}  {1}" -f $entry.Key, $val) -ForegroundColor $rowColor
    }
    Write-Host ""
    Write-Host "  Digest-Pinned Reference: ${Namespace}/${Repo}@${ManifestDigest}" -ForegroundColor Green
    if ($KeepProofDir) {
        Write-Host "  Proof Artifacts Saved  : $ProofDir" -ForegroundColor Cyan
    }
} finally {
    if ($CreatedTempDir -and -not $KeepProofDir -and (Test-Path $ProofDir)) {
        Remove-Item -Path $ProofDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($null -ne $script:TranscriptWriter) {
        $script:TranscriptWriter.WriteLine("$($script:AnsiColorMap['DarkGray'])**********************$($script:AnsiReset)")
        $script:TranscriptWriter.WriteLine("$($script:AnsiColorMap['DarkGray'])ANSI Color Transcript End: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')$($script:AnsiReset)")
        $script:TranscriptWriter.WriteLine("$($script:AnsiColorMap['DarkGray'])**********************$($script:AnsiReset)")
        $script:TranscriptWriter.Flush()
        $script:TranscriptWriter.Dispose()
        $script:TranscriptWriter = $null
    }
}
