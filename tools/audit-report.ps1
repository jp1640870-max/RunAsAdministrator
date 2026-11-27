<#
.SYNOPSIS
  Genera el reporte de auditoría (feature B4) en CSV.

.DESCRIPTION
  Responde: "qué apps pueden elevar, para quién y desde cuándo" (asignaciones de la
  política) + historial de eventos (telemetría append-only).

  REQUIERE CONSOLA ELEVADA: la telemetría vive en audit\ y no es legible por Users.

  Fuentes:
    %ProgramData%\RunAsAdministrator\policy.json             (asignaciones firmadas)
    %ProgramData%\RunAsAdministrator\audit\telemetry.jsonl  (eventos append-only)

.PARAMETER ProgramDataDir
  Carpeta de datos (por defecto %ProgramData%\RunAsAdministrator).

.PARAMETER OutFile
  CSV de salida (por defecto audit-report-<fecha>.csv en el directorio actual).

.PARAMETER OnlyEvents
  Exportar solo los eventos de telemetría (sin las asignaciones).
#>
[CmdletBinding()]
param(
    [string]$ProgramDataDir = "",
    [string]$OutFile = "",
    [switch]$OnlyEvents
)

$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    throw "El reporte de auditoría requiere una consola elevada (los eventos no son legibles por usuarios estándar)."
}

if (-not $ProgramDataDir) { $ProgramDataDir = Join-Path $env:ProgramData "RunAsAdministrator" }
$policyPath = Join-Path $ProgramDataDir "policy.json"
$telemetryPath = Join-Path $ProgramDataDir "audit\telemetry.jsonl"

if (-not $OutFile) {
    $OutFile = Join-Path (Get-Location) ("audit-report-" + (Get-Date -Format "yyyyMMdd-HHmmss") + ".csv")
}

$rows = New-Object System.Collections.Generic.List[object]

# 1) Asignaciones (política firmada)
if (-not $OnlyEvents) {
    if (-not (Test-Path $policyPath)) {
        Write-Warning "No se encontró política: $policyPath"
    }
    else {
        try {
            $policy = Get-Content $policyPath -Raw | ConvertFrom-Json
            foreach ($a in @($policy.apps)) {
                if ($null -eq $a) { continue }
                $rows.Add([pscustomobject]@{
                    Tipo      = "POLICY"
                    Nombre    = $a.name
                    Detalle   = $a.path
                    Usuarios  = ($a.users -join "; ")
                    Accion    = "grantedBy=" + $a.grantedBy
                    Fecha     = $a.grantedAt
                    Compat    = $a.compatFlag
                    SHA256    = $a.sha256
                    ArgsRegex = $a.argsRegex
                })
            }
        }
        catch { Write-Warning "No se pudo leer la política: $($_.Exception.Message)" }
    }
}

# 2) Eventos de telemetría (append-only)
if (Test-Path $telemetryPath) {
    foreach ($line in Get-Content $telemetryPath) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try { $e = $line | ConvertFrom-Json } catch { continue }
        $rows.Add([pscustomobject]@{
            Tipo      = "TELEMETRY"
            Nombre    = $e.appName
            Detalle   = $e.details
            Usuarios  = $e.caller
            Accion    = $e.action
            Fecha     = $e.ts
            Compat    = ""
            SHA256    = $e.argsHash
            ArgsRegex = ""
        })
    }
}
else {
    Write-Warning "No se encontró telemetría: $telemetryPath"
}

$rows | Export-Csv -Path $OutFile -NoTypeInformation -Encoding UTF8
Write-Host "Reporte exportado: $OutFile ($($rows.Count) filas)" -ForegroundColor Green
