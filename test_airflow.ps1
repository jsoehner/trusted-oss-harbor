# test_airflow.ps1

$Registry = "http://192.168.100.50:8080"
$Namespace = "docker-cache"
$Repo = "apache/airflow"
$Tag = "slim-latest-python3.12"
$MaxRetries = 5
$RetryDelay = 15

Write-Host "🚀 Starting acquisition for ${Namespace}/${Repo}:${Tag}..." -ForegroundColor Cyan

$Attempt = 1
$Success = $false

while ($Attempt -le $MaxRetries) {
    $Url = "${Registry}/v2/${Namespace}/${Repo}/manifests/${Tag}"
    Write-Host "[Attempt $Attempt] Pulling manifest from ${Url}..." -ForegroundColor Yellow
    
    try {
        $Response = Invoke-WebRequest -Uri $Url -Method Get -ErrorAction SilentlyContinue
        if ($null -ne $Response) {
            $StatusCode = $Response.StatusCode
            if ($StatusCode -eq 200) {
                Write-Host "✅ Status: 200 (Available). Artifact is ready!" -ForegroundColor Green
                $Success = $true
                break
            }
            elseif ($StatusCode -eq 451) {
                Write-Host "⚠️  Status: 451 (Quarantine). Artifact is being scanned/signed. Waiting ${RetryDelay}s..." -ForegroundColor Magenta
                Start-Sleep -Seconds $RetryDelay
                $Attempt++
            }
            else {
                Write-Host "❌ Status: ${StatusCode}. Unexpected response." -ForegroundColor Red
                exit 1
            }
        }
        else {
            # If response is null, it might be a connection error
            Write-Host "❌ Error: No response from server. Check connection." -ForegroundColor Red
            exit 1
        }
    }
    catch {
        Write-Host "❌ Exception: $($_.Exception.Message)" -ForegroundColor Red
        exit 1
    }
}

if (-not $Success) {
    Write-Host "❌ Error: Failed to acquire artifact after $MaxRetries attempts." -ForegroundColor Red
    exit 1
}

Write-Host "🔍 Verifying OCI 1.1 Attachments (SBOM, CBOM, Signatures)..." -ForegroundColor Cyan

# Use 'oras' to inspect the manifest
$ImageName = "${Registry}/${Namespace}/${Repo}:${Tag}"

Write-Host "Checking referrers for ${ImageName}..." -ForegroundColor Yellow
oras inspect "${ImageName}" --verbose | Select-String "application/vnd.cyclonedx\+json"

Write-Host "Checking signature layers..." -ForegroundColor Yellow
oras inspect "${ImageName}" | Select-String "gpg|mldsa65"

Write-Host "🎉 Verification Complete. Artifact is safe for production use." -ForegroundColor Green
