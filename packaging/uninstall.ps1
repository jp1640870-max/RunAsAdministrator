#requires -RunAsAdministrator
#requires -Version 5.1
<#
.SYNOPSIS
    Desinstala el servicio y, opcionalmente, los datos locales.
.DESCRIPTION
    No borra datos de auditoría por defecto. Use -RemoveData solo con confirmación.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles "RunAsAdministrator"),
    [string]$DataDir = (Join-Path $env:ProgramData "RunAsAdministrator"),
    [string]$ServiceName = "RunAsAdministratorService",
    [switch]$RemoveData
)

$ErrorActionPreference = "Stop"

Write-Host "Deteniendo y eliminando servicio..."
& sc.exe stop $ServiceName | Out-Null
Start-Sleep -Seconds 2
& sc.exe delete $ServiceName | Out-Null
Start-Sleep -Seconds 1

if (Test-Path $InstallDir) {
    Write-Host "Eliminando binarios de $InstallDir..."
    Remove-Item $InstallDir -Recurse -Force
}

if ($RemoveData) {
    if (Test-Path $DataDir) {
        Write-Warning "Eliminando datos locales (política, auditoría, credenciales): $DataDir"
        Remove-Item $DataDir -Recurse -Force
    }
} else {
    Write-Host "Datos conservados en $DataDir (incluida la auditoría)."
}

Write-Host "Desinstalación completada."
