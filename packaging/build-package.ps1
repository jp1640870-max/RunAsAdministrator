#requires -Version 5.1
<#
.SYNOPSIS
    Publica el producto de forma reproducible y genera hashes/manifiesto.
.DESCRIPTION
    No firma, no instala y no modifica servicios. Solo produce artefactos bajo
    artifacts/publish. El paquete es offline.
#>
[CmdletBinding()]
param(
    [string]$Configuration = "Release",
    [string]$Runtime = "win-x64",
    [string]$OutputRoot = (Join-Path $PSScriptRoot "..\artifacts")
)

$ErrorActionPreference = "Stop"
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$project = Join-Path $repoRoot "RunAsAdministrator\RunAsAdministrator.csproj"
$publishDir = Join-Path $OutputRoot "publish"
$stagingDir = Join-Path $OutputRoot "staging"

if (-not (Test-Path $project)) {
    throw "No se encontró el proyecto principal: $project"
}

if (Test-Path $publishDir) {
    Remove-Item $publishDir -Recurse -Force
}
New-Item -ItemType Directory -Path $publishDir -Force | Out-Null
New-Item -ItemType Directory -Path $stagingDir -Force | Out-Null

Write-Host "Publicando $project ($Configuration, $Runtime)..."
& dotnet publish $project `
    -c $Configuration `
    -r $Runtime `
    --self-contained false `
    -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true `
    -o $publishDir
if ($LASTEXITCODE -ne 0) {
    throw "dotnet publish falló con código $LASTEXITCODE"
}

# Manifiesto de hashes. Se calcula después de publicar y antes de firmar.
$hashFile = Join-Path $publishDir "SHA256SUMS.txt"
$hashLines = Get-ChildItem -Path $publishDir -File |
    Where-Object { $_.Name -ne "SHA256SUMS.txt" -and $_.Name -ne "BUILD-INFO.json" -and $_.Name -ne "SIGNING_PENDING.txt" } |
    Sort-Object Name |
    ForEach-Object {
        $hash = (Get-FileHash -Path $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        "$hash  $($_.Name)"
    }
$hashLines | Set-Content -Path $hashFile -Encoding UTF8

# Información de build. No incluye secretos ni certificados.
$commit = "unknown"
try {
    $commit = (& git -C $repoRoot rev-parse HEAD 2>$null).Trim()
    if ([string]::IsNullOrWhiteSpace($commit)) { $commit = "unknown" }
} catch { }

$buildInfo = [ordered]@{
    product        = "RunAsAdministrator"
    configuration  = $Configuration
    runtime        = $Runtime
    commit         = $commit
    builtAtUtc     = (Get-Date).ToUniversalTime().ToString("o")
    signed         = $false
    signingNote    = "Pendiente: ciberseguridad no ha entregado el certificado."
    appControl     = "Pendiente de verificar en el equipo de destino."
    publishDir     = $publishDir
}
$buildInfo | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $publishDir "BUILD-INFO.json") -Encoding UTF8

$pending = @(
    "FIRMA PENDIENTE",
    "",
    "El paquete se generó sin certificado Authenticode.",
    "No desplegar en producción hasta firmarlo y verificar App Control/SAC.",
    "Ver packaging/sign.ps1."
) -join [Environment]::NewLine
Set-Content -Path (Join-Path $publishDir "SIGNING_PENDING.txt") -Value $pending -Encoding UTF8

Write-Host "Paquete generado en: $publishDir"
Write-Host "Hashes: $hashFile"
Write-Host "Firma: PENDIENTE (ver packaging/sign.ps1)."
