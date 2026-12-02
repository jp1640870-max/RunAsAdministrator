#requires -RunAsAdministrator
#requires -Version 5.1
<#
.SYNOPSIS
    Instala el paquete en Program Files y registra el servicio.
.DESCRIPTION
    Requiere consola elevada. Verifica SHA256SUMS.txt antes de copiar.
    No modifica App Control/SAC/WDAC. No firma binarios.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$PublishDir,
    [string]$InstallDir = (Join-Path $env:ProgramFiles "RunAsAdministrator"),
    [string]$DataDir = (Join-Path $env:ProgramData "RunAsAdministrator"),
    [string]$ServiceName = "RunAsAdministratorService",
    [switch]$SkipService
)

$ErrorActionPreference = "Stop"
$publish = (Resolve-Path $PublishDir).Path
$manifestPath = Join-Path $publish "SHA256SUMS.txt"
$exeName = "RunAsAdministrator.exe"
$exePath = Join-Path $InstallDir $exeName

if (-not (Test-Path $manifestPath)) {
    throw "Falta SHA256SUMS.txt. Genere el paquete con build-package.ps1."
}
if (-not (Test-Path (Join-Path $publish $exeName))) {
    throw "Falta $exeName en $publish"
}

Write-Host "Verificando hashes del paquete..."
foreach ($line in Get-Content $manifestPath) {
    if ([string]::IsNullOrWhiteSpace($line)) { continue }
    $parts = $line -split "\s+", 2
    if ($parts.Count -ne 2) { throw "Línea de manifiesto inválida: $line" }
    $expected = $parts[0].ToLowerInvariant()
    $name = $parts[1].Trim()
    $file = Join-Path $publish $name
    if (-not (Test-Path $file)) { throw "El manifiesto referencia un archivo ausente: $name" }
    $actual = (Get-FileHash -Path $file -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "Hash no coincide para $name. Se aborta la instalación."
    }
}

if (Test-Path (Join-Path $publish "SIGNING_PENDING.txt")) {
    Write-Warning "El paquete NO está firmado. App Control/SAC puede bloquearlo."
}

# Detener y retirar el servicio anterior si existe.
if (-not $SkipService) {
    Write-Host "Deteniendo servicio anterior (si existe)..."
    & sc.exe stop $ServiceName | Out-Null
    Start-Sleep -Seconds 2
    & sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 1
}

Write-Host "Copiando binarios a $InstallDir..."
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
Get-ChildItem -Path $publish -File |
    Where-Object { $_.Name -notin @("SHA256SUMS.txt", "BUILD-INFO.json", "SIGNING_PENDING.txt") } |
    ForEach-Object {
        Copy-Item -Path $_.FullName -Destination (Join-Path $InstallDir $_.Name) -Force
    }

# ACL: SYSTEM/Administradores control total; Users solo lectura/ejecución.
Write-Host "Aplicando ACL a $InstallDir..."
& icacls $InstallDir /inheritance:r `
    /grant:r "*S-1-5-18:(OI)(CI)F" `
    "*S-1-5-32-544:(OI)(CI)F" `
    "*S-1-5-32-545:(OI)(CI)RX" `
    /T /C /Q | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls falló en $InstallDir" }

New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
& icacls $DataDir /inheritance:r `
    /grant:r "*S-1-5-18:(OI)(CI)F" `
    "*S-1-5-32-544:(OI)(CI)F" `
    "*S-1-5-32-545:(OI)(CI)RX" `
    /T /C /Q | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls falló en $DataDir" }

if (-not $SkipService) {
    Write-Host "Registrando servicio..."
    $binPath = "`"$exePath`" --service"
    New-Service -Name $ServiceName `
        -BinaryPathName $binPath `
        -DisplayName "RunAs Administrator Elevate Service" `
        -StartupType Automatic | Out-Null

    & sc.exe description $ServiceName "Whitelist elevate service (RunAsAdministrator)." | Out-Null
    Start-Service -Name $ServiceName
}

Write-Host "Instalación completada: $InstallDir"
Write-Host "Verifique: & '$exePath' --status"
Write-Host "Verifique: & '$exePath' --verify-policy '$DataDir\policy.json'"
