<#
.SYNOPSIS
  Instala / desinstala el servicio de elevación y el enrutamiento IFEO.

.DESCRIPTION
  - Instala el servicio RunAsAdministratorService (SYSTEM, arranque automático).
  - Con -RemoveIfeo también limpia el enrutamiento IFEO de todas las imágenes.

  REQUIERE EJECUTARSE COMO ADMINISTRADOR.

  Nota de seguridad: registrar IFEO "Debugger" es una técnica de persistencia que
  los EDR (p.ej. [REFERENCIA EDR ELIMINADA]) pueden monitorizar/bloquear. Coordinar con Seguridad.

.PARAMETER Exe
  Ruta explícita a RunAsAdministrator.exe.

.PARAMETER Uninstall
  Detiene y elimina el servicio.

.PARAMETER RemoveIfeo
  Además, quita el enrutamiento IFEO.

.PARAMETER Build
  Compilar si no se encuentra un binario.
#>
[CmdletBinding()]
param(
    [string]$Exe = "",
    [switch]$Uninstall,
    [switch]$RemoveIfeo,
    [switch]$Build
)

$ErrorActionPreference = "Stop"
. "$PSScriptRoot\_common.ps1"

# Debe correr elevado
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw "Este script requiere una consola ELEVADA (Ejecutar como administrador)." }

$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $Exe) { $Exe = Find-RunAsAdministratorExe -RepoRoot $repoRoot -Build:$Build }
if (-not $Exe) { throw "No se encontró RunAsAdministrator.exe. Compile primero o use -Build." }

if (-not $Uninstall) {
    Write-Host "Configurando ACLs de los almacenes locales..."
    $secRc = Invoke-RunAsAdministrator -Exe $Exe -Arguments @('--configure-security')
    if ($secRc -ne 0) { throw "No se pudieron configurar las ACLs (exit $secRc). Instalación abortada." }
}

$mode = if ($Uninstall) { '--uninstall-service' } else { '--install-service' }
Write-Host "$mode ..."
$rc = Invoke-RunAsAdministrator -Exe $Exe -Arguments @($mode)

if ($RemoveIfeo -or $Uninstall) {
    Write-Host "Limpiando IFEO..."
    Invoke-RunAsAdministrator -Exe $Exe -Arguments @('--remove-ifeo') | Out-Null
}

exit $rc
