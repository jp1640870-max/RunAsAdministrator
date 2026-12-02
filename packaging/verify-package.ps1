#requires -Version 5.1
<#
.SYNOPSIS
    Verifica el manifiesto SHA256 de un paquete publicado.
.DESCRIPTION
    No instala ni firma. Devuelve código 1 si algún hash no coincide.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$PublishDir
)

$ErrorActionPreference = "Stop"
$publish = (Resolve-Path $PublishDir).Path
$manifest = Join-Path $publish "SHA256SUMS.txt"
if (-not (Test-Path $manifest)) {
    throw "No existe $manifest"
}

$failed = 0
foreach ($line in Get-Content $manifest) {
    if ([string]::IsNullOrWhiteSpace($line)) { continue }
    $parts = $line -split "\s+", 2
    if ($parts.Count -ne 2) { Write-Error "Línea inválida: $line"; $failed++; continue }
    $expected = $parts[0].ToLowerInvariant()
    $name = $parts[1].Trim()
    $file = Join-Path $publish $name
    if (-not (Test-Path $file)) {
        Write-Error "Falta $name"
        $failed++
        continue
    }
    $actual = (Get-FileHash -Path $file -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -eq $expected) {
        Write-Host "OK  $name"
    } else {
        Write-Error "HASH NO COINCIDE  $name"
        $failed++
    }
}

if (Test-Path (Join-Path $publish "SIGNING_PENDING.txt")) {
    Write-Warning "El paquete no está firmado. App Control/SAC puede bloquearlo."
}

if ($failed -gt 0) {
    exit 1
}
Write-Host "Manifiesto verificado."
