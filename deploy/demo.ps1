<# Starts the local demo stack and explicitly seeds grants and registrations.
   Requires an edited root .env and an existing enabled username (bootstrap on
   a fresh database). Does not grant IdP administration or replace registrations. #>
[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$Username)

# Windows PowerShell treats native stderr as ErrorRecords when redirected.
# Docker reports build progress there; use exit codes to distinguish failures.
$ErrorActionPreference = 'Continue'
Push-Location (Split-Path $PSScriptRoot -Parent) -ErrorAction Stop
try {
    if (-not (Test-Path -LiteralPath '.env')) {
        throw 'Copy .env-example to .env and replace the required secrets first.'
    }
    $settings = @{}
    foreach ($line in Get-Content -LiteralPath '.env' -ErrorAction Stop) {
        if ($line -match '^([^#=]+)=(.*)$') {
            $settings[$matches[1].Trim()] = $matches[2]
        }
    }
    # Match Compose: exported environment values override the env file.
    foreach ($key in @('DB_USER', 'DB_NAME', 'DB_PORT', 'OIDC_DEMO_PORT', 'SAML_DEMO_PORT', 'IDP_ISSUER')) {
        $value = [Environment]::GetEnvironmentVariable($key)
        if ($null -ne $value) { $settings[$key] = $value }
    }
    $compose = @('compose', '--env-file', '.env', '-f', 'deploy/docker-compose.yml')
    & docker @compose up --build -d --wait
    if ($LASTEXITCODE -ne 0) { throw 'Demo stack startup failed.' }
    $oidcPort = if ($settings['OIDC_DEMO_PORT']) { $settings['OIDC_DEMO_PORT'] } else { '8081' }
    $samlPort = if ($settings['SAML_DEMO_PORT']) { $settings['SAML_DEMO_PORT'] } else { '8082' }
    $seeds = @(
        @{ File = 'seed.sql'; Variables = @('seed_username=' + $Username) },
        @{ File = 'seed-oauth.sql'; Variables = @("seed_redirect_uri=http://localhost:$oidcPort/login/oauth2/code/invoice-demo") },
        @{ File = 'seed-saml.sql'; Variables = @("seed_entity_id=http://saml.localtest.me:$samlPort/saml2/service-provider-metadata/sub-rosa", "seed_acs_url=http://saml.localtest.me:$samlPort/login/saml2/sso/sub-rosa") }
    )
    foreach ($seed in $seeds) {
        $arguments = $compose + @('exec', '-T', 'postgres', 'psql', '-U', $settings['DB_USER'], '-d', $settings['DB_NAME'], '-p', $settings['DB_PORT'], '-v', 'ON_ERROR_STOP=1')
        foreach ($variable in $seed.Variables) { $arguments += @('-v', $variable) }
        Get-Content -LiteralPath (Join-Path 'deploy' $seed.File) -ErrorAction Stop | & docker @arguments
        if ($LASTEXITCODE -ne 0) { throw ('Demo seeding failed: ' + $seed.File) }
    }
    Write-Host "Demo ready. IdP: $($settings['IDP_ISSUER'])"
    Write-Host "OIDC: http://localhost:$oidcPort/"
    Write-Host "SAML: http://saml.localtest.me:$samlPort/"
    Write-Host 'Follow docs/walkthrough.md for SSO and the explicit audit-viewer grant.'
} finally {
    Pop-Location
}
