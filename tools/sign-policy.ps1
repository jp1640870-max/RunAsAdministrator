<#
.SYNOPSIS
  Firma o verifica una política de whitelist (feature B3).

.DESCRIPTION
  Firma policy.json con la llave privada DPAPI del usuario actual.
  Sin -Path usa %ProgramData%\RunAsAdministrator\policy.json (ubicación de despliegue).

.PARAMETER Path
  Ruta al policy.json a firmar/verificar.

.PARAMETER Verify
  Solo verifica la firma contra la clave pública embebida (no modifica el archivo).

.PARAMETER Exe
  Ruta explícita a RunAsAdministrator.exe.

.PARAMETER Build
  Compilar si no se encuentra un binario.
#>
[CmdletBinding()]
param(
    [string]$Path = "",
    [switch]$Verify,
    [string]$Exe = "",
    [switch]$Build
)

$ErrorActionPreference = "Stop"
. "$PSScriptRoot\_common.ps1"

$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $Path) { $Path = Join-Path $env:ProgramData "RunAsAdministrator\policy.json" }
if (-not (Test-Path $Path)) { throw "No existe la política: $Path" }

if (-not $Verify) {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { throw "Firmar la política requiere una consola ELEVADA (Ejecutar como administrador)." }
}

if (-not $Exe) { $Exe = Find-RunAsAdministratorExe -RepoRoot $repoRoot -Build:$Build }
if (-not $Exe) { throw "No se encontró RunAsAdministrator.exe. Compile primero o use -Build." }

$mode = if ($Verify) { '--verify-policy' } else { '--sign-policy' }
Write-Host "Ejecutando $mode sobre $Path"
$rc = Invoke-RunAsAdministrator -Exe $Exe -Arguments @($mode, $Path)
exit $rc
