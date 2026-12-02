#requires -RunAsAdministrator
#requires -Version 5.1
<#
.SYNOPSIS
    Actualiza una instalación existente conservando un backup de binarios.
.DESCRIPTION
    Copia la instalación actual a una carpeta de backup y luego invoca install.ps1.
    No toca la política ni la auditoría.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$PublishDir,
    [string]$InstallDir = (Join-Path $env:ProgramFiles "RunAsAdministrator"),
    [string]$BackupRoot = (Join-Path $env:ProgramData "RunAsAdministrator\backups"),
    [int]$KeepBackups = 5
)

$ErrorActionPreference = "Stop"
$installer = Join-Path $PSScriptRoot "install.ps1"

if (-not (Test-Path $installer)) { throw "No se encontró install.ps1" }

if (Test-Path $InstallDir) {
    New-Item -ItemType Directory -Path $BackupRoot -Force | Out-Null
    $stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
    $backup = Join-Path $BackupRoot $stamp
    New-Item -ItemType Directory -Path $backup -Force | Out-Null
    Copy-Item -Path (Join-Path $InstallDir "*") -Destination $backup -Recurse -Force
    Write-Host "Backup creado: $backup"
}

try {
    & $installer -PublishDir $PublishDir -InstallDir $InstallDir -ServiceName "RunAsAdministratorService"
} catch {
    throw "install.ps1 falló: $($_.Exception.Message)"
}

# Retención de backups (solo binarios).
$backups = Get-ChildItem -Path $BackupRoot -Directory | Sort-Object Name -Descending
if ($backups.Count -gt $KeepBackups) {
    $backups | Select-Object -Skip $KeepBackups | ForEach-Object {
        Remove-Item $_.FullName -Recurse -Force
    }
}

Write-Host "Actualización completada."
