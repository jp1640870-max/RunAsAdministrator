#requires -RunAsAdministrator
#requires -Version 5.1
<#
.SYNOPSIS
    Restaura una copia previa de los binarios y reinicia el servicio.
.DESCRIPTION
    El directorio de backup debe contener los mismos archivos que la instalación.
    No restaura datos de auditoría ni la política.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$BackupDir,
    [string]$InstallDir = (Join-Path $env:ProgramFiles "RunAsAdministrator"),
    [string]$ServiceName = "RunAsAdministratorService"
)

$ErrorActionPreference = "Stop"
$backup = (Resolve-Path $BackupDir).Path
$exeName = "RunAsAdministrator.exe"
$exePath = Join-Path $InstallDir $exeName

if (-not (Test-Path (Join-Path $backup $exeName))) {
    throw "El backup no contiene $exeName"
}

Write-Host "Deteniendo servicio..."
& sc.exe stop $ServiceName | Out-Null
Start-Sleep -Seconds 2

Write-Host "Restaurando binarios desde $backup..."
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
Get-ChildItem -Path $backup -File | ForEach-Object {
    Copy-Item -Path $_.FullName -Destination (Join-Path $InstallDir $_.Name) -Force
}

& icacls $InstallDir /inheritance:r `
    /grant:r "*S-1-5-18:(OI)(CI)F" `
    "*S-1-5-32-544:(OI)(CI)F" `
    "*S-1-5-32-545:(OI)(CI)RX" `
    /T /C /Q | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls falló en $InstallDir" }

Write-Host "Iniciando servicio..."
& sc.exe start $ServiceName
if ($LASTEXITCODE -ne 0) { throw "sc start falló con código $LASTEXITCODE" }

Write-Host "Rollback completado."
