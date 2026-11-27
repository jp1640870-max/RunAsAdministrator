<#
.SYNOPSIS
  Genera el par de llaves de firma de la política (feature B3).

.DESCRIPTION
  - Llave PRIVADA: %ProgramData%\RunAsAdministrator\config\policy_private.key
    (protegida con DPAPI, ámbito CurrentUser: solo el admin que la generó puede firmar).
  - Llave PÚBLICA: se embebe en RunAsAdministrator\Core\PolicyPublicKey.cs
    (hay que RECOMPILAR el proyecto para que el binario verifique con la nueva clave).

  Ejecutar UNA vez por entorno de firma. Rotar llaves = volver a ejecutar + recompilar
  + volver a firmar la política.

  En producción se recomienda migrar a un modelo central (la privada en un HSM/servidor
  de firma) manteniendo la pública embebida en el binario.

.PARAMETER Exe
  Ruta explícita a RunAsAdministrator.exe (opcional).

.PARAMETER SourceRoot
  Raíz del repo donde reescribir RunAsAdministrator\Core\PolicyPublicKey.cs (por defecto, la detecta).

.PARAMETER Build
  Compilar si no se encuentra un binario.
#>
[CmdletBinding()]
param(
    [string]$Exe = "",
    [string]$SourceRoot = "",
    [switch]$Build
)

$ErrorActionPreference = "Stop"
. "$PSScriptRoot\_common.ps1"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw "Este script requiere una consola ELEVADA (Ejecutar como administrador)." }

$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $SourceRoot) { $SourceRoot = $repoRoot }

if (-not $Exe) { $Exe = Find-RunAsAdministratorExe -RepoRoot $repoRoot -Build:$Build }
if (-not $Exe) { throw "No se encontró RunAsAdministrator.exe. Compile primero o use -Build." }

Write-Host "Usando binario: $Exe"
Write-Host "Reescribiendo clave pública en el árbol de fuentes: $SourceRoot"

$rc = Invoke-RunAsAdministrator -Exe $Exe -Arguments @('--gen-keypair', $SourceRoot)
if ($rc -ne 0) { throw "gen-keypair falló (exit $rc)" }

Write-Host ""
Write-Host "OK. RECOMPILE el proyecto (dotnet build) para embeber la nueva clave pública." -ForegroundColor Green
Write-Host "Se conserva la entropía DPAPI de credenciales ('RunAsAdmin_Security_v2.0'); ver docs/MODIFICACIONES.md."
