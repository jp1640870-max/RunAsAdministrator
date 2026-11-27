<#
.SYNOPSIS
  Verifica la línea base T1: ACLs de los almacenes locales y archivos sensibles.

.DESCRIPTION
  Debe ejecutarse en una consola ELEVADA después de:
    RunAsAdministrator.exe --configure-security
    (o tools\install-service.ps1)

  Comprueba:
    - config, logs, audit, state: sin acceso para Users/Authenticated/Interactive/Everyone.
    - policy.json: lectura para Users (el shim aún la necesita), sin escritura.
    - service-cred.bin y policy_private.key: sin acceso para usuarios estándar.
    - la carpeta legacy de Public Documents no queda accesible a Users.

  Exit code 0 = PASS; 1 = fallo o falta elevación.

.PARAMETER ProgramDataDir
  Carpeta de datos (por defecto %ProgramData%\RunAsAdministrator).
#>
[CmdletBinding()]
param(
    [string]$ProgramDataDir = ""
)

$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "Este test requiere una consola ELEVADA (Ejecutar como administrador)."
    exit 1
}

if (-not $ProgramDataDir) { $ProgramDataDir = Join-Path $env:ProgramData "RunAsAdministrator" }

# SIDs que no deben tener Allow en los almacenes protegidos.
$badSids = @(
    "S-1-1-0",      # Everyone
    "S-1-5-4",      # INTERACTIVE
    "S-1-5-11",     # Authenticated Users
    "S-1-5-32-545"  # BUILTIN\Users
)
$usersSid = "S-1-5-32-545"

function Get-IdentitySid([System.Security.Principal.IdentityReference]$Identity) {
    if ($null -eq $Identity) { return "" }
    if ($Identity -is [System.Security.Principal.SecurityIdentifier]) { return $Identity.Value }
    try { return $Identity.Translate([System.Security.Principal.SecurityIdentifier]).Value }
    catch { return $Identity.Value }
}

function Get-AllowSids([string]$Path) {
    $acl = Get-Acl -LiteralPath $Path
    return @($acl.Access | Where-Object { $_.AccessControlType -eq "Allow" } | ForEach-Object { Get-IdentitySid $_.IdentityReference })
}

$failures = New-Object System.Collections.Generic.List[string]
$checks = 0

function Test-NoBadSids([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) {
        Write-Host "SKIP  $Path (no existe)"
        return
    }
    $script:checks++
    $found = @(Get-AllowSids $Path | Where-Object { $badSids -contains $_ } | Select-Object -Unique)
    if ($found.Count -gt 0) {
        $failures.Add("$Path permite acceso a SID(s): $($found -join ', ')")
        Write-Host "FAIL  $Path -> $($found -join ', ')" -ForegroundColor Red
    } else {
        Write-Host "PASS  $Path" -ForegroundColor Green
    }
}

function Test-InheritanceDisabled([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) {
        Write-Host "SKIP  $Path (no existe)"
        return
    }
    $script:checks++
    $acl = Get-Acl -LiteralPath $Path
    if ($acl.AreAccessRulesProtected) {
        Write-Host "PASS  $Path (herencia deshabilitada)" -ForegroundColor Green
    } else {
        $failures.Add("$Path conserva herencia de ACL.")
        Write-Host "FAIL  $Path -> herencia habilitada" -ForegroundColor Red
    }
}

function Test-OwnerIsAdmin([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) {
        Write-Host "SKIP  $Path (no existe)"
        return
    }
    $script:checks++
    $owner = (Get-Acl -LiteralPath $Path).Owner
    $ownerSid = ""
    try {
        $ownerSid = (New-Object System.Security.Principal.NTAccount($owner)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    } catch { $ownerSid = $owner }

    if ($ownerSid -eq "S-1-5-18" -or $ownerSid -eq "S-1-5-32-544") {
        Write-Host "PASS  $Path (owner $owner)" -ForegroundColor Green
        return
    }
    try {
        $adminGroup = Get-LocalGroup -SID "S-1-5-32-544" -ErrorAction Stop
        $admins = Get-LocalGroupMember -Group $adminGroup.Name -ErrorAction Stop
        if ($admins | Where-Object { $_.SID.Value -eq $ownerSid }) {
            Write-Host "PASS  $Path (owner $owner es admin)" -ForegroundColor Green
            return
        }
    } catch { }
    $failures.Add("$Path tiene owner no administrativo: $owner")
    Write-Host "FAIL  $Path -> owner $owner" -ForegroundColor Red
}

function Test-PolicyReadable([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) {
        Write-Host "SKIP  $Path (no existe)"
        return
    }
    $script:checks++
    $allow = Get-Acl -LiteralPath $Path | Select-Object -ExpandProperty Access |
        Where-Object { $_.AccessControlType -eq "Allow" -and (Get-IdentitySid $_.IdentityReference) -eq $usersSid }
    if (-not $allow) {
        $failures.Add("$Path no es legible por BUILTIN\Users (el shim fallará).")
        Write-Host "FAIL  $Path -> Users sin lectura" -ForegroundColor Red
        return
    }
    $writes = @($allow | Where-Object {
        ($_.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::Write) -ne 0 -or
        ($_.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::Modify) -ne 0 -or
        ($_.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::FullControl) -ne 0
    })
    if ($writes.Count -gt 0) {
        $failures.Add("$Path es escribible por BUILTIN\Users.")
        Write-Host "FAIL  $Path -> Users puede escribir" -ForegroundColor Red
    } else {
        Write-Host "PASS  $Path (Users: solo lectura)" -ForegroundColor Green
    }
}

Write-Host "=== RunAsAdministrator: línea base T1 ==="
Write-Host "Datos: $ProgramDataDir"
Write-Host ""

Test-InheritanceDisabled $ProgramDataDir
Test-OwnerIsAdmin $ProgramDataDir
Test-InheritanceDisabled (Join-Path $ProgramDataDir "config")
Test-OwnerIsAdmin (Join-Path $ProgramDataDir "config")
Test-InheritanceDisabled (Join-Path $ProgramDataDir "logs")
Test-OwnerIsAdmin (Join-Path $ProgramDataDir "logs")
Test-InheritanceDisabled (Join-Path $ProgramDataDir "audit")
Test-OwnerIsAdmin (Join-Path $ProgramDataDir "audit")
Test-InheritanceDisabled (Join-Path $ProgramDataDir "state")
Test-OwnerIsAdmin (Join-Path $ProgramDataDir "state")
Test-NoBadSids (Join-Path $ProgramDataDir "config")
Test-NoBadSids (Join-Path $ProgramDataDir "logs")
Test-NoBadSids (Join-Path $ProgramDataDir "audit")
Test-NoBadSids (Join-Path $ProgramDataDir "state")
Test-InheritanceDisabled (Join-Path $ProgramDataDir "policy.json")
Test-OwnerIsAdmin (Join-Path $ProgramDataDir "policy.json")
Test-PolicyReadable (Join-Path $ProgramDataDir "policy.json")
Test-InheritanceDisabled (Join-Path $ProgramDataDir "config\service-cred.bin")
Test-OwnerIsAdmin (Join-Path $ProgramDataDir "config\service-cred.bin")
Test-NoBadSids (Join-Path $ProgramDataDir "config\service-cred.bin")
Test-InheritanceDisabled (Join-Path $ProgramDataDir "config\policy_private.key")
Test-OwnerIsAdmin (Join-Path $ProgramDataDir "config\policy_private.key")
Test-NoBadSids (Join-Path $ProgramDataDir "config\policy_private.key")
Test-OwnerIsAdmin (Join-Path $ProgramDataDir "audit\telemetry.jsonl")
Test-NoBadSids (Join-Path $ProgramDataDir "audit\telemetry.jsonl")
Test-OwnerIsAdmin (Join-Path $ProgramDataDir "state\ifeo-registered.txt")
Test-NoBadSids (Join-Path $ProgramDataDir "state\ifeo-registered.txt")
Test-OwnerIsAdmin (Join-Path $ProgramDataDir "state\runtime-compat.json")
Test-NoBadSids (Join-Path $ProgramDataDir "state\runtime-compat.json")

# Legacy: si existe, no debe quedar expuesto.
$commonDocs = [Environment]::GetFolderPath([System.Environment+SpecialFolder]::CommonDocuments)
Test-NoBadSids (Join-Path $commonDocs "RunAsAdministrator")
Test-OwnerIsAdmin (Join-Path $commonDocs "RunAsAdministrator")
Test-NoBadSids (Join-Path $commonDocs "RunAsAdmin")
Test-OwnerIsAdmin (Join-Path $commonDocs "RunAsAdmin")

Write-Host ""
if ($failures.Count -gt 0) {
    Write-Host "RESULTADO: FAIL ($($failures.Count) problema(s), $checks comprobación(es))" -ForegroundColor Red
    foreach ($f in $failures) { Write-Host " - $f" -ForegroundColor Red }
    exit 1
}

Write-Host "RESULTADO: PASS ($checks comprobación(es))" -ForegroundColor Green
exit 0
