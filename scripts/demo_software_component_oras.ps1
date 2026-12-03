<#
.SYNOPSIS
    Interactive PowerShell demo showing all HTTP requests/responses and ORAS CLI calls
    for querying software components, inspecting quarantined versions with reasons,
    and recommending updated known-safe local package bumps (FAQ #10).

.DESCRIPTION
    Software-component counterpart to scripts/demo_container_acquisition_oras.ps1 and
    PowerShell edition of scripts/demo_software_component_oras.sh. Paginates across
    8 Operations Team talk-track pages:
      Stage 0   : [Platform Ops / SRE] Registry health & OCI v2 conformance (/healthz, /v2/)
      Stage 1   : [Developers] Component catalog, clean versions & HTTP 451 quarantine state
      Stage 2A  : [Developers + ORAS] Query component SBOM/CBOM (ORAS + /bom/lookup)
      Stage 2B  : [Governance / AppSec] CBOM crypto risk, cert hygiene & PQC readiness
      Stage 3   : [Orchestrators / Pipeline Owners] Hybrid GPG + ML-DSA-65 signature gate
      Stage 4   : [Governance / GRC] Quarantined versions, block reasons & provenance ledger
      Stage 5   : [Cross-Team Handoff] Safe local package bumps, Browser UI & 6-Gate summary

.EXAMPLE
    .\scripts\demo_software_component_oras.ps1 "pypi:requests"

.EXAMPLE
    .\scripts\demo_software_component_oras.ps1 "pypi:requests" -OciImage "chainguard/jre:latest" -NoClear -OpenDashboard

.EXAMPLE
    .\scripts\demo_software_component_oras.ps1 "pkg:maven/org.springframework.boot/spring-boot-starter-web" -Detailed -NoPause -TranscriptPath ".\demo-software.log"
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [Alias("Package", "Purl")]
    [string]$Component = "pypi:requests",
    [ValidateSet("auto", "pypi", "maven", "oci")]
    [string]$Ecosystem = "auto",
    [string]$Version = "",
    [Alias("Image")]
    [string]$OciImage = "",
    [string]$Namespace = "",
    [string]$RegistryHost = "oss.jsigroup.local:8080",
    [ValidateSet("http", "https")]
    [string]$Scheme = "http",
    [string]$ProofDir = "",
    [switch]$KeepProofDir,
    [Alias("FullOutput", "ShowAll")]
    [switch]$Detailed,
    [switch]$RawJson,
    [switch]$ShowHeaders,
    [Alias("NonInteractive", "Batch")]
    [switch]$NoPause,
    [switch]$NoClear,
    [Alias("OpenUI")]
    [switch]$OpenDashboard,
    [string]$TranscriptPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($PSBoundParameters.Count -eq 0) {
    Write-Host ""
    Write-Host "================================================================================" -ForegroundColor DarkCyan
    Write-Host "  Trusted OSS Registry — Software Component & ORAS Verification Demo" -ForegroundColor Cyan
    Write-Host "================================================================================" -ForegroundColor DarkCyan
    Write-Host "Demonstrates FAQ #10: query software components with ORAS & Gatekeeper APIs," -ForegroundColor Yellow
    Write-Host "inspect quarantined versions with reasons, and suggest safe local version bumps." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "Usage:" -ForegroundColor White
    Write-Host "  .\scripts\demo_software_component_oras.ps1 <component> [Options]" -ForegroundColor Gray
    Write-Host ""
    Write-Host "Component Formats:" -ForegroundColor White
    Write-Host "  requests                                   (defaults to pypi)" -ForegroundColor Gray
    Write-Host "  pypi:requests@2.32.3                       (explicit ecosystem & version)" -ForegroundColor Gray
    Write-Host "  pkg:pypi/requests@2.32.3                   (canonical Package URL)" -ForegroundColor Gray
    Write-Host "  maven:org.springframework.boot:spring-boot-starter-web" -ForegroundColor Gray
    Write-Host "  pkg:maven/org.springframework.boot/spring-boot-starter-web@3.4.0" -ForegroundColor Gray
    Write-Host ""
    Write-Host "Examples:" -ForegroundColor White
    Write-Host "  # Inspect PyPI 'requests' for quarantined versions, reasons & safe upgrades" -ForegroundColor DarkGray
    Write-Host "  .\scripts\demo_software_component_oras.ps1 `"pypi:requests`"" -ForegroundColor Green
    Write-Host ""
    Write-Host "  # Inspect PyPI component, query an OCI bundle via ORAS, and open the Advisory UI" -ForegroundColor DarkGray
    Write-Host "  .\scripts\demo_software_component_oras.ps1 `"pypi:requests`" -OciImage `"chainguard/jre:latest`" -OpenDashboard -NoClear" -ForegroundColor Green
    Write-Host ""
    Write-Host "  # Inspect a Maven artifact using canonical PURL and save ANSI transcript" -ForegroundColor DarkGray
    Write-Host "  .\scripts\demo_software_component_oras.ps1 `"pkg:maven/org.springframework.boot/spring-boot-starter-web`" -Detailed -NoPause -TranscriptPath `".\demo-software.log`"" -ForegroundColor Green
    Write-Host ""
    Write-Host "Presentation & Operator Controls:" -ForegroundColor White
    Write-Host "  -NoClear        : Keep interactive pauses without clearing the terminal." -ForegroundColor Gray
    Write-Host "  -NoPause        : Run continuously with no interactive pauses (CI/transcripts)." -ForegroundColor Gray
    Write-Host "  -OpenDashboard  : Launch the Security Advisory Center UI in your default browser." -ForegroundColor Gray
    Write-Host ""
    exit 0
}

# ------------------------------------------------------------------------------
# ANSI Transcript Writer & Write-Host Wrapper
# ------------------------------------------------------------------------------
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
        if ($NoNewline -and $text.StartsWith("`r")) { return }
        $cleanText = $text.TrimStart("`r")
        $ansiLine = if ($PSBoundParameters.ContainsKey("ForegroundColor") -and $script:AnsiColorMap.ContainsKey($ForegroundColor.ToString())) {
            "$($script:AnsiColorMap[$ForegroundColor.ToString()])${cleanText}$($script:AnsiReset)"
        } else {
            $cleanText
        }
        if ($NoNewline) { $script:TranscriptWriter.Write($ansiLine) } else { $script:TranscriptWriter.WriteLine($ansiLine) }
    }
}

# ------------------------------------------------------------------------------
# Formatting, Pagination, HTTP & CLI Helpers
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
        param([string]$Label, [string]$Text, [ConsoleColor]$Color)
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
    param([Parameter(Mandatory)][int]$PageNumber, [Parameter(Mandatory)][string]$NextTitle)
    $isRedirected = $false
    try { $isRedirected = [Console]::IsInputRedirected } catch { $isRedirected = $false }
    if ($script:PauseDisabled -or $isRedirected) { return }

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
    if (-not $NoClear) { try { Clear-Host } catch {} }
}

function Write-Section { param([string]$Title); Write-Host ""; Write-Host ">>> $Title" -ForegroundColor Yellow }

function Write-Kv {
    param([Parameter(Mandatory)][string]$Key, [AllowEmptyString()][string]$Value = "", [ConsoleColor]$ValueColor = "Gray", [int]$Indent = 4)
    Write-Host ("{0}{1,-22} : {2}" -f (" " * $Indent), $Key, $Value) -ForegroundColor $ValueColor
}

function Get-Prop {
    param([Parameter(Mandatory)]$Object, [Parameter(Mandatory)][string]$Name, $Default = $null)
    if ($null -ne $Object -and $Object.PSObject.Properties[$Name]) { return $Object.$Name }
    return $Default
}

function Invoke-LoggedHttpRequest {
    param(
        [Parameter(Mandatory)][string]$Uri,
        [switch]$ShowBodyPreview,
        [int]$MaxBodyLines = 20,
        [string]$OutFile = ""
    )
    Write-Host "  [REQUEST ] GET $Uri" -ForegroundColor Blue
    $statusCode = 0
    $bodyText = ""
    $respHeaders = @{}
    $isPs7 = $PSVersionTable.PSVersion.Major -ge 7

    try {
        $iwrParams = @{ Uri = $Uri; Method = "GET"; TimeoutSec = 120 }
        if (-not $isPs7) { $iwrParams["UseBasicParsing"] = $true } else { $iwrParams["SkipHttpErrorCheck"] = $true }
        $resp = Invoke-WebRequest @iwrParams
        $statusCode = [int]$resp.StatusCode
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
            [System.IO.File]::WriteAllText($OutFile, $bodyText, [System.Text.UTF8Encoding]::new($false))
        }
    } catch [System.Net.WebException] {
        $webResp = $_.Exception.Response
        if ($null -ne $webResp) {
            $statusCode = [int]$webResp.StatusCode
            $stream = $webResp.GetResponseStream()
            if ($null -ne $stream) {
                $reader = New-Object System.IO.StreamReader($stream)
                $bodyText = $reader.ReadToEnd()
                $reader.Close()
            }
        } else {
            Write-Host "  [ERROR   ] Connection failed to ${Uri}: $($_.Exception.Message)" -ForegroundColor Red
            exit 1
        }
    }

    $col = if ($statusCode -ge 200 -and $statusCode -lt 300) { "Green" } elseif ($statusCode -eq 451) { "Magenta" } elseif ($statusCode -eq 404) { "Yellow" } else { "Red" }
    Write-Host "  [RESPONSE] HTTP $statusCode" -ForegroundColor $col
    if ($OutFile -and $statusCode -eq 200 -and (Test-Path $OutFile)) {
        $fi = Get-Item $OutFile
        $sha = (Get-FileHash -Path $OutFile -Algorithm SHA256).Hash.ToLowerInvariant()
        Write-Host "  [DOWNLOAD] $($fi.Name) ($($fi.Length) bytes | sha256:$($sha.Substring(0,12))...) -> $OutFile" -ForegroundColor DarkGreen
    }
    if ($ShowHeaders) {
        foreach ($hk in ($respHeaders.Keys | Sort-Object)) {
            Write-Host "             ${hk}: $($respHeaders[$hk])" -ForegroundColor DarkGray
        }
    }
    if ($ShowBodyPreview -and -not [string]::IsNullOrWhiteSpace($bodyText)) {
        Write-Host "  [BODY    ]" -ForegroundColor DarkCyan
        $lines = ($bodyText -split "`r?`n")
        $take = if ($Detailed -or $MaxBodyLines -le 0) { $lines.Count } else { [Math]::Min($MaxBodyLines, $lines.Count) }
        for ($i = 0; $i -lt $take; $i++) { Write-Host "             $($lines[$i])" -ForegroundColor Gray }
    }
    return [pscustomobject]@{ StatusCode = $statusCode; Body = $bodyText; Headers = $respHeaders }
}

function Invoke-LoggedCli {
    param([Parameter(Mandatory)][string]$Exe, [string[]]$ArgsList = @(), [switch]$AllowNonZero, [switch]$QuietOutput)
    Write-Host ("  [CLI CMD ] $Exe " + ($ArgsList -join " ")) -ForegroundColor Blue
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $output = & $Exe @ArgsList 2>&1
    $exitCode = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    $outText = ($output | ForEach-Object { $_.ToString() }) -join "`n"
    if (-not $QuietOutput -and -not [string]::IsNullOrWhiteSpace($outText)) {
        Write-Host "  [CLI OUT ]" -ForegroundColor DarkCyan
        foreach ($l in ($outText -split "`r?`n")) { Write-Host "             $l" -ForegroundColor Gray }
    }
    if ($exitCode -ne 0 -and -not $AllowNonZero) {
        Write-Host "  [FAIL] Command exited with code $exitCode" -ForegroundColor Red
        exit $exitCode
    }
    return [pscustomobject]@{ ExitCode = $exitCode; Output = $outText }
}

# ------------------------------------------------------------------------------
# Parse Component Spec
# ------------------------------------------------------------------------------
$rawSpec = $Component.Trim()
$componentName = $rawSpec
$parsedEco = ""
$parsedVer = ""

if ($rawSpec -match '^pkg:([a-zA-Z0-9._-]+)/(.+)$') {
    $parsedEco = $Matches[1].ToLowerInvariant()
    $rest = $Matches[2]
    if ($rest -match '^(.+)@([^@]+)$') { $componentName = $Matches[1]; $parsedVer = $Matches[2] } else { $componentName = $rest }
    if ($parsedEco -eq "maven" -and $componentName.Contains("/")) {
        $idx = $componentName.IndexOf("/")
        $componentName = $componentName.Substring(0, $idx) + ":" + $componentName.Substring($idx + 1)
    }
} elseif ($rawSpec -match '^(pypi|maven|oci):(.+)$') {
    $parsedEco = $Matches[1].ToLowerInvariant()
    $rest = $Matches[2]
    if ($rest -match '^(.+)@([^@]+)$') { $componentName = $Matches[1]; $parsedVer = $Matches[2] } else { $componentName = $rest }
} else {
    if ($rawSpec -match '^(.+)@([^@]+)$') { $componentName = $Matches[1]; $parsedVer = $Matches[2] }
    if ($componentName.Contains(":") -and $Ecosystem -eq "auto") { $parsedEco = "maven" }
}

$eco = if ($Ecosystem -eq "auto") { if ($parsedEco) { $parsedEco } else { "pypi" } } else { $Ecosystem.ToLowerInvariant() }
$targetVersion = if ($Version) { $Version } else { $parsedVer }
if ($eco -eq "oci" -and -not $OciImage) {
    $OciImage = if ($targetVersion) { "${componentName}:${targetVersion}" } else { "${componentName}:latest" }
}

$registryUrl = "${Scheme}://${RegistryHost}"
$orasCommonArgs = @()
if ($Scheme -eq "http") { $orasCommonArgs += "--plain-http" }
$orasVerboseArgs = @($orasCommonArgs)
if ($ShowHeaders) { $orasVerboseArgs += "--debug" }

$repoRoot = Split-Path -Parent $PSScriptRoot
$pqcVerifyScript = Join-Path $repoRoot "client-templates/pqc-verify.py"

$createdTempDir = $false
if (-not $ProofDir) {
    $ProofDir = Join-Path ([System.IO.Path]::GetTempPath()) ("trusted-oss-sw-demo-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
    $createdTempDir = $true
}
New-Item -ItemType Directory -Path $ProofDir -Force | Out-Null

$gateCatalog    = "PENDING"
$gateSbom       = "PENDING"
$gateCbom       = "PENDING"
$gateSignatures = "PENDING"
$gateQuarantine = "PENDING"
$gateUpgrade    = "PENDING"

$safeVersion    = ""
$resolvedPurl   = ""
$artifactSha256 = ""
$sbomFile       = Join-Path $ProofDir "sbom.cdx.json"
$cbomFile       = Join-Path $ProofDir "cbom.cdx.json"
$sbomSigGpg     = Join-Path $ProofDir "sbom.cdx.json.asc"
$sbomSigPqc     = Join-Path $ProofDir "sbom.cdx.json.mldsa65"
$cbomSigGpg     = Join-Path $ProofDir "cbom.cdx.json.asc"
$cbomSigPqc     = Join-Path $ProofDir "cbom.cdx.json.mldsa65"

try {
    if (-not $script:PauseDisabled -and -not $NoClear) { try { Clear-Host } catch {} }

    Write-Banner "TRUSTED OSS REGISTRY — SOFTWARE COMPONENT & ORAS VERIFICATION DEMO (FAQ #10)"
    Write-Host "  Registry URL  : $registryUrl" -ForegroundColor White
    Write-Host "  Ecosystem     : $eco" -ForegroundColor White
    $verSuffix = if ($targetVersion) { "@$targetVersion" } else { "" }
    Write-Host "  Component     : ${componentName}${verSuffix}" -ForegroundColor White
    if ($OciImage) { Write-Host "  ORAS Bundle   : $OciImage" -ForegroundColor White }
    Write-Host "  Proof Dir     : $ProofDir" -ForegroundColor White

    $hasOras = $null -ne (Get-Command oras -ErrorAction SilentlyContinue)
    if ($hasOras) {
        Write-Host "  ORAS CLI      : installed" -ForegroundColor White
    } else {
        Write-Host "  ORAS CLI      : not found (optional unless -OciImage is set; install via winget install ORASProject.ORAS)" -ForegroundColor Yellow
    }

    Write-Host ""
    Write-Host "  DEMO ROADMAP BY OPERATIONS TEAM (FAQ #10 WALKTHROUGH):" -ForegroundColor Yellow
    Write-Host "    1. Platform Ops / SRE             -> Stage 0  : Registry health & OCI v2 conformance" -ForegroundColor Gray
    Write-Host "    2. Developers                     -> Stage 1  : Component catalog, clean versions & HTTP 451 state" -ForegroundColor Gray
    Write-Host "    3. Developers (ORAS + /bom/lookup)-> Stage 2A : Query software component & pull SBOM/CBOM" -ForegroundColor Gray
    Write-Host "    4. Governance / AppSec            -> Stage 2B : CBOM crypto risk, cert hygiene & PQC posture" -ForegroundColor Gray
    Write-Host "    5. Orchestrators / Pipeline Owners-> Stage 3  : Hybrid GPG + ML-DSA-65 signature gate" -ForegroundColor Gray
    Write-Host "    6. Governance / GRC               -> Stage 4  : Quarantined versions, block reasons & provenance" -ForegroundColor Gray
    Write-Host "    7. Cross-Team Handoff             -> Stage 5  : Safe local package bumps, Browser UI & 6-Gate summary" -ForegroundColor Gray

    Wait-DemoPage -PageNumber 0 -NextTitle "Stage 0 — Platform Ops / SRE (Registry Health & OCI v2)"

    # STAGE 0
    Write-TeamBanner -BorderColor DarkCyan -Team "PLATFORM OPS / SRE" `
        -RoleMission "Operates shared CNCF Harbor & Gatekeeper artifact registries, signing infrastructure, and quarantine scanners for Python, Java, and OCI workloads." `
        -Backstory "Built on the open-source CNCF Harbor OCI/ORAS registry, Gatekeeper adds unified PyPI/Maven/OCI quarantine and signing. Before teams query packages, SRE verifies liveness, CVSS threshold, signing readiness, and Harbor OCI v2 conformance." `
        -SecurityFocus "Confirming fail-closed scanning and dual signing are live before any developer or CI runner trusts the catalog." `
        -Highlights @("Verify Gatekeeper liveness, CVSS policy threshold & signing readiness", "Confirm OCI v2 / ORAS conformance alongside PyPI & Maven endpoints")
    Write-Banner "STAGE 0 — REGISTRY HEALTH & OCI V2 CONFORMANCE CHECK"

    Write-Section "0.1 Gatekeeper Liveness & Signing Authority Readiness"
    $rHealth = Invoke-LoggedHttpRequest -Uri "${registryUrl}/healthz" -ShowBodyPreview:$RawJson
    if ($rHealth.StatusCode -eq 200 -and $rHealth.Body) {
        $h = $rHealth.Body | ConvertFrom-Json
        Write-Kv "Status"         ([string](Get-Prop $h "status" "unknown")) "Green"
        Write-Kv "Version"        ([string](Get-Prop $h "version" "unknown")) "Cyan"
        Write-Kv "Signing Ready"  ([string](Get-Prop $h "signing_authority_ready" "false")) "Green"
        Write-Kv "CVSS Threshold" ([string](Get-Prop $h "cvss_fail_threshold" "7.0"))
    }
    Write-Section "0.2 OCI Distribution Spec v2 Root Probe"
    $null = Invoke-LoggedHttpRequest -Uri "${registryUrl}/v2/" -ShowBodyPreview:$RawJson

    Wait-DemoPage -PageNumber 1 -NextTitle "Stage 1 — Developers (Component Catalog & HTTP 451 Quarantine State)"

    # STAGE 1
    Write-TeamBanner -BorderColor Green -Team "DEVELOPERS" `
        -RoleMission "Manages local pyproject.toml, requirements.txt, pom.xml, and build.gradle dependencies without hitting surprise HTTP 451 build breaks." `
        -Backstory "A developer's build hit HTTP 451 or needs a vetted package version. Instead of retrying blindly, they query Gatekeeper's catalog to see every cached clean version, every quarantined version, and the active serving_latest_version." `
        -SecurityFocus "Preventing vulnerable or malicious PyPI/Maven packages from entering local dev environments or CI builds." `
        -Highlights @("Inspect cached CLEAN vs. QUARANTINED versions for the target component", "Identify the active serving_latest_version tagged by Gatekeeper", "Eliminate blind HTTP 451 retry loops in pip, uv, and Maven")
    Write-Banner "STAGE 1 — COMPONENT CATALOG, CLEAN VERSIONS & QUARANTINE STATE"

    $encComp = [Uri]::EscapeDataString($componentName)
    Write-Section "1.1 Query Unified Component Lifecycle (/catalog/vulnerabilities)"
    $rVuln = Invoke-LoggedHttpRequest -Uri "${registryUrl}/catalog/vulnerabilities?ecosystem=${eco}&components=${encComp}&verify_signatures=true" -ShowBodyPreview:$RawJson
    if ($rVuln.StatusCode -eq 200 -and $rVuln.Body) {
        $v = $rVuln.Body | ConvertFrom-Json
        $totCount   = [int](Get-Prop $v.summary "total" 0)
        $cleanCount = [int](Get-Prop $v.summary "clean" 0)
        $quarCount  = [int](Get-Prop $v.summary "quarantined" 0)
        if ($v.history -and $v.history.Count -gt 0) {
            $safeVersion = [string](Get-Prop $v.history[0] "serving_latest_version" "")
        }
        if (-not $safeVersion -and $v.components) {
            $firstClean = @($v.components | Where-Object { $_.vulnerability_status -eq "CLEAN" }) | Select-Object -First 1
            if ($firstClean) { $safeVersion = [string]$firstClean.version }
        }
        if (-not $targetVersion) { $targetVersion = $safeVersion }
        if (-not $targetVersion -and $v.components -and $v.components.Count -gt 0) { $targetVersion = [string]$v.components[0].version }

        Write-Kv "CVSS Fail Threshold" ([string](Get-Prop $v "cvss_fail_threshold" "7.0"))
        Write-Kv "Catalog Summary"     "total=$totCount | clean=$cleanCount | quarantined=$quarCount" "Cyan"
        Write-Kv "Serving Latest"      $(if ($safeVersion) { $safeVersion } else { "none cached yet" }) $(if ($safeVersion) { "Green" } else { "Yellow" })

        $cleanItems = @($v.components | Where-Object { $_.vulnerability_status -eq "CLEAN" })
        if ($cleanItems.Count -gt 0) {
            Write-Host "  [RELEASABLE CLEAN VERSIONS]" -ForegroundColor Green
            $lim = if ($Detailed) { $cleanItems.Count } else { [Math]::Min(5, $cleanItems.Count) }
            for ($i = 0; $i -lt $lim; $i++) {
                $ci = $cleanItems[$i]
                $tags = if ($ci.tags) { ($ci.tags -join ",") } else { "" }
                Write-Kv "Clean [$($ci.version)]" "ClamAV=$($ci.clamav_status) | maxCVSS=$($ci.max_cvss) | GPG=$($ci.signature_valid) | PQC=$($ci.pqc_signed) | tags=$tags" "Green"
            }
        }
        if ($v.quarantined -and $v.quarantined.Count -gt 0) {
            Write-Host "  [QUARANTINED / BLOCKED VERSIONS (HTTP 451)]" -ForegroundColor Red
            foreach ($qi in $v.quarantined) {
                $cves = if ($qi.cve_ids) { ($qi.cve_ids -join ", ") } else { "" }
                $rep = if ($qi.superseded_by) { $qi.superseded_by } else { "none" }
                Write-Kv "Blocked [$($qi.version)]" "maxCVSS=$($qi.max_cvss) | CVEs=$cves | safe_replacement=$rep" "Red"
            }
        }
        $gateCatalog = if ($cleanCount -gt 0) { "PASS ($cleanCount clean, $quarCount quarantined)" } elseif ($quarCount -gt 0) { "WARN (0 clean cached, $quarCount quarantined)" } else { "WARN (not cached yet in $eco)" }
    } else {
        $gateCatalog = "FAIL (HTTP $($rVuln.StatusCode))"
    }

    Wait-DemoPage -PageNumber 2 -NextTitle "Stage 2A — Developers + ORAS (FAQ #10 Step 1: Query Component & BOMs)"

    # STAGE 2A
    Write-TeamBanner -BorderColor Green -Team "DEVELOPERS (USING ORAS + /bom/lookup — FAQ #10 STEP 1)" `
        -OrasActions "oras resolve  |  oras discover  |  oras blob fetch  |  /bom/lookup" `
        -RoleMission "Inspects software packages, transitive dependencies, and attached CycloneDX 1.6 SBOM/CBOM attestations before locking versions." `
        -Backstory "For OCI/ORAS bundles, the developer runs 'oras resolve', 'oras discover', and 'oras blob fetch' to inspect embedded software packages. For native PyPI/Maven packages, they query '/bom/lookup?purl=...' to pull the same dual-signed CycloneDX 1.6 SBOM and CBOM." `
        -SecurityFocus "Verifying exact software bill of materials and SHA-256 integrity across both OCI bundles and native language ecosystems." `
        -Highlights @("Inspect OCI/ORAS bundles and list embedded packages from SBOM referrers", "Fetch signed CycloneDX 1.6 SBOM & CBOM for native PyPI/Maven via PURL", "Save BOMs and detached signatures locally for offline verification")
    Write-Banner "STAGE 2A — QUERY SOFTWARE COMPONENT & PULL SBOM/CBOM (FAQ #10 STEP 1)"

    if ($OciImage) {
        Write-Section "2.1 ORAS Query for OCI/ORAS Software Bundle ($OciImage)"
        if ($hasOras) {
            $ociParts = $OciImage -split ":", 2
            $ociRepo = $ociParts[0]
            $ociTag = if ($ociParts.Count -gt 1) { $ociParts[1] } else { "latest" }
            $ociNs = $Namespace
            if (-not $ociNs) {
                $firstSeg = ($ociRepo -split "/")[0].ToLowerInvariant()
                switch ($firstSeg) {
                    "ghcr.io" { $ociNs = "ghcr-cache"; $ociRepo = $ociRepo.Substring($firstSeg.Length + 1) }
                    "cgr.dev" { $ociNs = "chainguard-cache"; $ociRepo = $ociRepo.Substring($firstSeg.Length + 1) }
                    "docker.io" { $ociNs = "docker-cache"; $ociRepo = $ociRepo.Substring($firstSeg.Length + 1) }
                    "quay.io" { $ociNs = "quay-cache"; $ociRepo = $ociRepo.Substring($firstSeg.Length + 1) }
                    default { $ociNs = if ($firstSeg.EndsWith("-cache")) { $firstSeg } else { "${firstSeg}-cache" } }
                }
            }
            $orasRef = if ($ociNs -eq "chainguard-cache") { "${RegistryHost}/chainguard-cache/${ociRepo}:${ociTag}" } else { "${RegistryHost}/virtual/${ociNs}/${ociRepo}:${ociTag}" }
            $res = Invoke-LoggedCli -Exe "oras" -ArgsList (@("resolve") + $orasVerboseArgs + @($orasRef)) -AllowNonZero
            $ociDigest = ($res.Output -split "`r?`n" | Where-Object { $_ -match '^sha256:' } | Select-Object -Last 1)
            if ($ociDigest) {
                $ociDigest = $ociDigest.Trim()
                $discRef = if ($ociNs -eq "chainguard-cache") { "${RegistryHost}/${ociNs}/${ociRepo}@${ociDigest}" } else { "${RegistryHost}/virtual/${ociNs}/${ociRepo}@${ociDigest}" }
                $null = Invoke-LoggedCli -Exe "oras" -ArgsList (@("discover") + $orasVerboseArgs + @("--artifact-type", "application/vnd.cyclonedx+json", "--format", "tree", $discRef)) -AllowNonZero
                $discJson = Invoke-LoggedCli -Exe "oras" -ArgsList (@("discover") + $orasCommonArgs + @("--artifact-type", "application/vnd.cyclonedx+json", "--format", "json", $discRef)) -AllowNonZero -QuietOutput
                if ($discJson.ExitCode -eq 0 -and $discJson.Output) {
                    try {
                        $dj = $discJson.Output | ConvertFrom-Json
                        $sbomRef = @($dj.referrers | Where-Object { $_.annotations.'io.cyclonedx.type' -eq "sbom" }) | Select-Object -First 1
                        if ($sbomRef) {
                            $ociSbomOut = Join-Path $ProofDir "oci-bundle-sbom.cdx.json"
                            $null = Invoke-LoggedCli -Exe "oras" -ArgsList (@("blob", "fetch") + $orasVerboseArgs + @("--output", $ociSbomOut, "${RegistryHost}/${ociNs}/${ociRepo}@$($sbomRef.digest)")) -AllowNonZero
                            if (Test-Path $ociSbomOut) {
                                $osObj = Get-Content $ociSbomOut -Raw | ConvertFrom-Json
                                $ocCnt = if ($osObj.components) { $osObj.components.Count } else { 0 }
                                Write-Kv "ORAS Embedded Pkgs" "$ocCnt components in $OciImage" "Green"
                            }
                        }
                    } catch {}
                }
            }
        } else {
            Write-Host "  [WARN] 'oras' CLI not installed; skipping live ORAS bundle inspection." -ForegroundColor Yellow
        }
    }

    if ($targetVersion) {
        if ($eco -eq "maven" -and $componentName.Contains(":")) {
            $idx = $componentName.IndexOf(":")
            $resolvedPurl = "pkg:maven/$($componentName.Substring(0,$idx))/$($componentName.Substring($idx+1))@${targetVersion}"
        } else {
            $resolvedPurl = "pkg:${eco}/${componentName}@${targetVersion}"
        }
    }

    Write-Section "2.2 Fetch Signed CycloneDX 1.6 SBOM & CBOM via /bom/lookup"
    if ($resolvedPurl) {
        $encPurl = [Uri]::EscapeDataString($resolvedPurl)
        Write-Kv "Canonical PURL" $resolvedPurl "Cyan"

        $rSbom = Invoke-LoggedHttpRequest -Uri "${registryUrl}/bom/lookup?purl=${encPurl}&bom_type=sbom&include_signatures=true" -ShowBodyPreview:$RawJson
        if ($rSbom.StatusCode -eq 200 -and $rSbom.Body) {
            $sb = $rSbom.Body | ConvertFrom-Json
            $artifactSha256 = [string](Get-Prop $sb "artifact_sha256" "")
            if ($sb.sbom) { [System.IO.File]::WriteAllText($sbomFile, ($sb.sbom | ConvertTo-Json -Depth 20), [System.Text.UTF8Encoding]::new($false)) }
            if ($sb.signature_gpg) { [System.IO.File]::WriteAllText($sbomSigGpg, [string]$sb.signature_gpg, [System.Text.UTF8Encoding]::new($false)) }
            if ($sb.signature_mldsa65) { [System.IO.File]::WriteAllText($sbomSigPqc, [string]$sb.signature_mldsa65, [System.Text.UTF8Encoding]::new($false)) }
            $compCnt = if ($sb.sbom -and $sb.sbom.components) { $sb.sbom.components.Count } else { 0 }
            Write-Kv "Artifact SHA-256" $artifactSha256
            Write-Kv "SBOM Components"  "$compCnt" "Green"
            $gateSbom = "PASS (CycloneDX 1.6, $compCnt components)"
        } else {
            $gateSbom = "WARN (HTTP $($rSbom.StatusCode) for $resolvedPurl)"
        }

        $rCbom = Invoke-LoggedHttpRequest -Uri "${registryUrl}/bom/lookup?purl=${encPurl}&bom_type=cbom&include_signatures=true" -ShowBodyPreview:$RawJson
        if ($rCbom.StatusCode -eq 200 -and $rCbom.Body) {
            $cb = $rCbom.Body | ConvertFrom-Json
            if ($cb.cbom) { [System.IO.File]::WriteAllText($cbomFile, ($cb.cbom | ConvertTo-Json -Depth 20), [System.Text.UTF8Encoding]::new($false)) }
            if ($cb.signature_gpg) { [System.IO.File]::WriteAllText($cbomSigGpg, [string]$cb.signature_gpg, [System.Text.UTF8Encoding]::new($false)) }
            if ($cb.signature_mldsa65) { [System.IO.File]::WriteAllText($cbomSigPqc, [string]$cb.signature_mldsa65, [System.Text.UTF8Encoding]::new($false)) }
        }
    } else {
        Write-Host "  [WARN] No cached version found to construct a PURL (pass -Version <ver>)." -ForegroundColor Yellow
        $gateSbom = "WARN (no cached version)"
    }

    Wait-DemoPage -PageNumber 3 -NextTitle "Stage 2B — Governance / AppSec (CBOM Crypto Risk & PQC Posture)"

    # STAGE 2B
    Write-TeamBanner -BorderColor Magenta -Team "GOVERNANCE, RISK & COMPLIANCE / APPSEC" `
        -OrasActions "Inspecting CycloneDX 1.6 CBOM & /catalog/crypto-risk" `
        -RoleMission "Evaluates cryptographic algorithms, certificate hygiene, and Post-Quantum Cryptography (CNSA 2.0 / FIPS 203-204) readiness across software packages." `
        -Backstory "Before approving a Python wheel, Java JAR, or container bundle for production, AppSec inspects the signed CBOM and /catalog/crypto-risk to separate Active vs. Passive crypto risks." `
        -SecurityFocus "Detecting weak ciphers (MD5/SHA-1/RC4), expired truststore certs, and PQC compiled-vs-coding gaps early." `
        -Highlights @("Separate Active vs. Passive cryptographic risks in software archives", "Audit embedded X.509/JKS certificates for expiration and weak keys", "Track Post-Quantum (ML-KEM / ML-DSA) adoption across libraries")
    Write-Banner "STAGE 2B — GOVERNANCE WORKFLOW: CBOM CRYPTO RISK & PQC POSTURE"

    if (Test-Path $cbomFile) {
        $cbObj = Get-Content $cbomFile -Raw | ConvertFrom-Json
        $props = @{}
        if ($cbObj.metadata -and $cbObj.metadata.properties) {
            foreach ($p in $cbObj.metadata.properties) { $props[$p.name] = [string]$p.value }
        }
        $cbStatus = if ($props.ContainsKey("trusted-oss:crypto-scan-status")) { $props["trusted-oss:crypto-scan-status"] } else { "UNKNOWN" }
        $cbScope  = if ($props.ContainsKey("trusted-oss:scan-scope")) { $props["trusted-oss:scan-scope"] } else { "archive" }
        $cbRisk   = if ($props.ContainsKey("trusted-oss:crypto-risk-level")) { $props["trusted-oss:crypto-risk-level"] } else { "NONE" }
        $cbPqc    = if ($props.ContainsKey("trusted-oss:pqc-adoption-status")) { $props["trusted-oss:pqc-adoption-status"] } else { "UNKNOWN" }
        Write-Kv "Scan Status / Scope" "$cbStatus [$cbScope]" "Cyan"
        Write-Kv "Risk Level"          $cbRisk
        Write-Kv "PQC Adoption"        $cbPqc "Cyan"
        $gateCbom = "PASS ($cbStatus | risk=$cbRisk | $cbPqc)"
    } else {
        $gateCbom = "WARN (CBOM not downloaded)"
    }
    Write-Section "2.3 Catalog Cryptographic Risk Posture (/catalog/crypto-risk)"
    $null = Invoke-LoggedHttpRequest -Uri "${registryUrl}/catalog/crypto-risk?ecosystem=${eco}&components=${encComp}" -ShowBodyPreview:$RawJson

    Wait-DemoPage -PageNumber 4 -NextTitle "Stage 3 — Orchestrators & Pipeline Owners (Hybrid Signatures)"

    # STAGE 3
    Write-TeamBanner -BorderColor Yellow -Team "ORCHESTRATORS & PIPELINE OWNERS (ADMISSION GATE)" `
        -OrasActions "Verifying Detached GPG (.asc) & ML-DSA-65 (.mldsa65) Signatures" `
        -RoleMission "Enforces signed-only artifact admission in CI/CD pipelines before builds install packages or promote releases." `
        -Backstory "The pipeline downloads Gatekeeper's classical RSA-3072 GPG and Post-Quantum NIST FIPS 204 ML-DSA-65 public keys and verifies the detached signatures on the fetched SBOM and CBOM offline." `
        -SecurityFocus "Guaranteeing zero tampering in transit and quantum-resilient supply-chain integrity." `
        -Highlights @("Fetch Registry public keys from /keys/", "Verify RSA-3072 GPG detached signatures offline with gpg --verify", "Verify NIST FIPS 204 ML-DSA-65 post-quantum signatures with pqc-verify.py")
    Write-Banner "STAGE 3 — PUBLIC KEYS & DETACHED CRYPTOGRAPHIC SIGNATURES"

    Write-Section "3.1 Fetch Registry Public Signing Keys (GPG & ML-DSA-65)"
    $gpgPubFile = Join-Path $ProofDir "trusted-oss-pubkey.asc"
    $pqcPubFile = Join-Path $ProofDir "trusted-oss-mldsa65.pub"
    $null = Invoke-LoggedHttpRequest -Uri "${registryUrl}/keys/trusted-oss-pubkey.asc" -OutFile $gpgPubFile
    $null = Invoke-LoggedHttpRequest -Uri "${registryUrl}/keys/trusted-oss-mldsa65.pub" -OutFile $pqcPubFile
    $null = Invoke-LoggedHttpRequest -Uri "${registryUrl}/keys/trusted-oss-mldsa65.fingerprint" -ShowBodyPreview

    $sigParts = @()
    if ((Get-Command gpg -ErrorAction SilentlyContinue) -and (Test-Path $sbomFile) -and (Test-Path $sbomSigGpg)) {
        Write-Section "3.2 Local Classical GPG (RSA-3072) Verification"
        $env:GNUPGHOME = Join-Path $ProofDir "gnupg"
        New-Item -ItemType Directory -Path $env:GNUPGHOME -Force | Out-Null
        $null = Invoke-LoggedCli -Exe "gpg" -ArgsList @("--batch", "--quiet", "--import", $gpgPubFile) -AllowNonZero
        $gOk = 0
        if ((Invoke-LoggedCli -Exe "gpg" -ArgsList @("--batch", "--verify", $sbomSigGpg, $sbomFile) -AllowNonZero).ExitCode -eq 0) { $gOk++ }
        if ((Test-Path $cbomFile) -and (Test-Path $cbomSigGpg)) {
            if ((Invoke-LoggedCli -Exe "gpg" -ArgsList @("--batch", "--verify", $cbomSigGpg, $cbomFile) -AllowNonZero).ExitCode -eq 0) { $gOk++ }
        }
        if ($gOk -gt 0) { $sigParts += "GPG ($gOk/2)" }
    }
    $pyCmd = Get-Command python3 -ErrorAction SilentlyContinue
    if (-not $pyCmd) { $pyCmd = Get-Command python -ErrorAction SilentlyContinue }
    if ($pyCmd -and (Test-Path $pqcVerifyScript) -and (Test-Path $sbomFile) -and (Test-Path $sbomSigPqc)) {
        Write-Section "3.3 Local Post-Quantum NIST FIPS 204 (ML-DSA-65) Verification"
        $pOk = 0
        if ((Invoke-LoggedCli -Exe $pyCmd.Source -ArgsList @($pqcVerifyScript, $sbomFile, $sbomSigPqc, $pqcPubFile) -AllowNonZero).ExitCode -eq 0) { $pOk++ }
        if ((Test-Path $cbomFile) -and (Test-Path $cbomSigPqc)) {
            if ((Invoke-LoggedCli -Exe $pyCmd.Source -ArgsList @($pqcVerifyScript, $cbomFile, $cbomSigPqc, $pqcPubFile) -AllowNonZero).ExitCode -eq 0) { $pOk++ }
        }
        if ($pOk -gt 0) { $sigParts += "ML-DSA-65 ($pOk/2)" }
    }
    $gateSignatures = if ($sigParts.Count -gt 0) { "PASS (" + ($sigParts -join " + ") + ")" } else { "WARN (no offline signatures verified)" }

    Wait-DemoPage -PageNumber 5 -NextTitle "Stage 4 — Governance / GRC (FAQ #10 Step 2: Quarantine Reasons & Provenance)"

    # STAGE 4
    Write-TeamBanner -BorderColor Magenta -Team "GOVERNANCE, RISK & COMPLIANCE (FAQ #10 STEP 2 — QUARANTINE & REASONS)" `
        -RoleMission "Audits why specific package versions were quarantined, tracks CVE severity and OSV/NVD links, and maintains tamper-evident HMAC provenance." `
        -Backstory "When a team asks 'why was my package version blocked with HTTP 451?', GRC queries /catalog/advisories and /audit/activity to show exact CVE IDs, CVSS scores, ClamAV/archive block reasons, and the verified safe replacement." `
        -SecurityFocus "Full visibility into every blocked or quarantined software version across PyPI, Maven, and OCI." `
        -Highlights @("List quarantined versions with exact CVE IDs, CVSS scores & severity", "Inspect real-time BLOCKED events (ClamAV, Zip-Slip, CVSS >= 7.0) in /audit/activity", "Verify tamper-evident HMAC-SHA384 provenance records in /audit/provenance")
    Write-Banner "STAGE 4 — QUARANTINED VERSIONS, BLOCK REASONS & PROVENANCE LEDGER"

    Write-Section "4.1 Target Component Advisories & Quarantine Reasons (/catalog/advisories)"
    $rAdv = Invoke-LoggedHttpRequest -Uri "${registryUrl}/catalog/advisories?ecosystem=${eco}&component=${encComp}" -ShowBodyPreview:$RawJson
    $advCount = 0
    if ($rAdv.StatusCode -eq 200 -and $rAdv.Body) {
        $advObj = $rAdv.Body | ConvertFrom-Json
        $advCount = [int](Get-Prop $advObj "count" 0)
        Write-Kv "Component Advisories" "$advCount" $(if ($advCount -eq 0) { "Green" } else { "Red" })
        foreach ($a in @($advObj.advisories)) {
            $cves = if ($a.cve_ids) { ($a.cve_ids -join ", ") } else { "" }
            $sup = if ($a.superseded_by) { $a.superseded_by } else { "none cached yet" }
            Write-Kv "Quarantined [$($a.version)]" "[$($a.severity)] CVSS=$($a.max_cvss) | status=$($a.status) | CVEs=$cves" "Red"
            Write-Kv "  Safe Replacement" $sup "Green"
            Write-Kv "  Guidance"         ([string]$a.remediation_guidance) "Cyan"
            if (-not $safeVersion -and $a.superseded_by) { $safeVersion = [string]$a.superseded_by }
        }
        $gateQuarantine = if ($advCount -gt 0) { "WARN ($advCount quarantined/vulnerable versions — upgrade required)" } else { "PASS (0 active advisories for $componentName)" }
    }

    if ($advCount -eq 0) {
        Write-Section "4.1b Catalog-Wide Quarantined Snapshot (All Ecosystems — Demo Reference)"
        $rAllAdv = Invoke-LoggedHttpRequest -Uri "${registryUrl}/catalog/advisories?limit=5" -ShowBodyPreview:$RawJson
        if ($rAllAdv.StatusCode -eq 200 -and $rAllAdv.Body) {
            $aaObj = $rAllAdv.Body | ConvertFrom-Json
            Write-Kv "Catalog Quarantined" "$(Get-Prop $aaObj 'count' 0) total active advisories across PyPI/Maven/OCI" "Cyan"
            foreach ($a in @($aaObj.advisories | Select-Object -First 5)) {
                $cves = if ($a.cve_ids) { ($a.cve_ids -join ", ") } else { "" }
                $sup = if ($a.superseded_by) { $a.superseded_by } else { "none" }
                Write-Kv "$($a.ecosystem):$($a.component)@$($a.version)" "[$($a.severity) $($a.max_cvss)] $cves -> safe: $sup" "Yellow"
            }
        }
    }

    Write-Section "4.2 Real-Time Pull-Through Block Reasons (/audit/activity)"
    $rAct = Invoke-LoggedHttpRequest -Uri "${registryUrl}/audit/activity?limit=25" -ShowBodyPreview:$RawJson
    if ($rAct.StatusCode -eq 200 -and $rAct.Body) {
        $actObj = $rAct.Body | ConvertFrom-Json
        $blkEvents = @($actObj.events | Where-Object { $_.event -match 'BLOCKED|QUARANTINED' })
        Write-Kv "Recent Block Events" "$($blkEvents.Count) (in latest 25 activity events)" $(if ($blkEvents.Count -gt 0) { "Yellow" } else { "Green" })
        foreach ($ev in ($blkEvents | Select-Object -First 5)) {
            Write-Kv ([string]$ev.event) "$($ev.timestamp) | $($ev.ecosystem):$($ev.component)@$($ev.version) — $($ev.details)" "Yellow"
        }
    }

    Write-Section "4.3 Tamper-Evident HMAC-SHA384 Provenance Ledger (/audit/provenance)"
    $rProv = Invoke-LoggedHttpRequest -Uri "${registryUrl}/audit/provenance?limit=500"
    if ($rProv.StatusCode -eq 200 -and $rProv.Body -and $artifactSha256) {
        $pObj = $rProv.Body | ConvertFrom-Json
        $match = @($pObj.records | Where-Object { $_.sha256 -eq $artifactSha256 }) | Select-Object -Last 1
        if ($match) {
            Write-Host "  [MATCHED PROVENANCE RECORD]" -ForegroundColor Green
            Write-Kv "Timestamp"    ([string]$match.timestamp)
            Write-Kv "Artifact"     ([string]$match.artifact)
            Write-Kv "ClamAV / CVE" "$($match.clamav_status) | $($match.cve_status)" "Green"
            Write-Kv "PQC Status"   ([string]$match.pqc_status) "Cyan"
        }
    }

    Wait-DemoPage -PageNumber 6 -NextTitle "Stage 5 — Cross-Team Handoff (FAQ #10 Step 3: Safe Upgrades & Browser UI)"

    # STAGE 5
    Write-TeamBanner -BorderColor Cyan -Team "CROSS-TEAM HANDOFF (FAQ #10 STEP 3 — SAFE LOCAL PACKAGE BUMPS)" `
        -OrasActions "Apply Safe Version Bump -> uv / pip / mvn / pinned @sha256:" `
        -RoleMission "Turns security findings into immediate, copy-pasteable dependency upgrades for Python, Java, and container teams." `
        -Backstory "With all 6 gates evaluated, developers receive the exact verified clean version to bump in pyproject.toml, pom.xml, or Dockerfile—plus a browser link to the Security Advisory Center UI." `
        -SecurityFocus "Closing the loop from HTTP 451 quarantine to verified, dual-signed safe package upgrades in minutes." `
        -Highlights @("Bump local manifests to Gatekeeper's verified CLEAN version", "Use catalog_frontend.py --remediate --wait if no clean version is cached yet", "Launch the Security Advisory Center UI in any browser for live triage")
    Write-Banner "STAGE 5 — SAFE UPGRADE RECOMMENDATIONS & 6-GATE APPROVAL SUMMARY"

    $gateUpgrade = if ($safeVersion) { "PASS (recommended safe version: $safeVersion)" } else { "WARN (no clean cached version — run --remediate --wait)" }

    Write-Host ("  {0,-20}  {1}" -f "Gate", "Result") -ForegroundColor White
    Write-Host ("  {0,-20}  {1}" -f ("-" * 20), ("-" * 52)) -ForegroundColor DarkGray
    foreach ($row in @(
        @("ComponentCatalog",   $gateCatalog),
        @("SbomVerified",       $gateSbom),
        @("CbomVerified",       $gateCbom),
        @("SignaturesVerified", $gateSignatures),
        @("QuarantineAudited",  $gateQuarantine),
        @("SafeUpgradeReady",   $gateUpgrade)
    )) {
        $gc = if ($row[1].StartsWith("PASS")) { "Green" } elseif ($row[1].StartsWith("FAIL")) { "Red" } else { "Yellow" }
        Write-Host ("  {0,-20}  {1}" -f $row[0], $row[1]) -ForegroundColor $gc
    }

    Write-Host ""
    Write-Host "  RECOMMENDED LOCAL PACKAGE BUMP (FAQ #10 STEP 3):" -ForegroundColor Yellow
    if ($safeVersion) {
        switch ($eco) {
            "pypi" {
                Write-Host "    uv add '${componentName}>=${safeVersion}'" -ForegroundColor Green
                Write-Host "    pip install '${componentName}==${safeVersion}'" -ForegroundColor Green
            }
            "maven" {
                Write-Host "    Update ${componentName} <version>${safeVersion}</version> in pom.xml / build.gradle" -ForegroundColor Green
            }
            "oci" {
                Write-Host "    Pull clean tag ${componentName}:${safeVersion}, run 'oras resolve', and pin @sha256:..." -ForegroundColor Green
            }
        }
    } else {
        Write-Host "    No clean version is cached yet. Trigger auto-remediation to fetch, scan & dual-sign the newest clean release:" -ForegroundColor Yellow
        Write-Host "    `$env:GATEKEEPER_ADMIN_TOKEN='<token>'; python scripts/catalog_frontend.py --url $registryUrl --ecosystem $eco --components $componentName --remediate --wait" -ForegroundColor Cyan
    }

    $dashboardUrl = "${registryUrl}/catalog/advisories/dashboard"
    Write-Host ""
    Write-Host "  SECURITY ADVISORY CENTER (OPERATOR BROWSER UI — POWERED BY HARBOR + GATEKEEPER):" -ForegroundColor Yellow
    Write-Host "    Built on top of open-source CNCF Harbor (OCI/ORAS storage & referrers), Gatekeeper's" -ForegroundColor Gray
    Write-Host "    zero-JS HTML dashboard unifies PyPI, Maven & OCI with KPI cards, CRITICAL/HIGH badges," -ForegroundColor Gray
    Write-Host "    clickable OSV/NVD links, and clean UPGRADE_TO targets for any operator." -ForegroundColor Gray
    Write-Host "    URL                : $dashboardUrl" -ForegroundColor Gray
    Write-Host "    RSS 2.0 Feed       : ${registryUrl}/catalog/advisories.rss" -ForegroundColor Gray
    Write-Host "    Open on Windows PS : Start-Process `"$dashboardUrl`"" -ForegroundColor Cyan
    Write-Host "    Open on macOS      : open `"$dashboardUrl`"" -ForegroundColor Cyan
    Write-Host "    Open on Linux      : xdg-open `"$dashboardUrl`"" -ForegroundColor Cyan

    if ($OpenDashboard) {
        Write-Host "  [BROWSER] Launching Security Advisory Center UI: $dashboardUrl" -ForegroundColor Green
        try {
            if ($IsLinux) {
                Start-Process "xdg-open" -ArgumentList $dashboardUrl
            } elseif ($IsMacOS) {
                Start-Process "open" -ArgumentList $dashboardUrl
            } else {
                Start-Process $dashboardUrl
            }
        } catch {
            Write-Host "  [WARN] Could not launch browser automatically: $($_.Exception.Message). Open $dashboardUrl manually." -ForegroundColor Yellow
        }
    }

    if ($KeepProofDir) { Write-Host "  Proof Artifacts    : $ProofDir" -ForegroundColor Cyan }
} finally {
    if ($createdTempDir -and -not $KeepProofDir -and (Test-Path $ProofDir)) {
        Remove-Item -Path $ProofDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($null -ne $script:TranscriptWriter) {
        $script:TranscriptWriter.WriteLine("$($script:AnsiColorMap['DarkGray'])**********************$($script:AnsiReset)")
        $script:TranscriptWriter.WriteLine("$($script:AnsiColorMap['DarkGray'])ANSI Color Transcript End: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')$($script:AnsiReset)")
        $script:TranscriptWriter.WriteLine("$($script:AnsiColorMap['DarkGray'])**********************$($script:AnsiReset)")
        $script:TranscriptWriter.Dispose()
    }
}
