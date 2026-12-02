#requires -Version 5.1
<#
.SYNOPSIS
    Firma Authenticode de los binarios del paquete.
.DESCRIPTION
    Si no hay certificado, NO simula la firma: escribe SIGNING_PENDING.txt.
    El thumbprint se pasa por parámetro o por RAS_SIGN_CERT_THUMBPRINT.
    No guarda contraseñas ni secretos.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Path,
    [string]$CertThumbprint = $env:RAS_SIGN_CERT_THUMBPRINT,
    [string]$TimestampUrl = "http://timestamp.digicert.com",
    [switch]$Timestamp
)

$ErrorActionPreference = "Stop"
$publishDir = (Resolve-Path $Path).Path
$pendingFile = Join-Path $publishDir "SIGNING_PENDING.txt"

if ([string]::IsNullOrWhiteSpace($CertThumbprint)) {
    $message = @(
        "FIRMA PENDIENTE",
        "",
        "No se proporcionó un certificado Authenticode.",
        "Este paquete NO está firmado y no debe desplegarse en producción.",
        "Ciberseguridad debe entregar el certificado y su thumbprint.",
        "Luego ejecutar:",
        "  `$env:RAS_SIGN_CERT_THUMBPRINT = '<thumbprint>'",
        "  .\packaging\sign.ps1 -Path '$publishDir'"
    ) -join [Environment]::NewLine
    Set-Content -Path $pendingFile -Value $message -Encoding UTF8
    Write-Warning "Firma omitida: no hay certificado. Se escribió $pendingFile"
    exit 0
}

function Find-SignTool {
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }

    $kits = Join-Path ${env:ProgramFiles(x86)} "Windows Kits\10\bin"
    if (Test-Path $kits) {
        $candidate = Get-ChildItem -Path $kits -Filter signtool.exe -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match "\\x64\\signtool\.exe$" } |
            Sort-Object FullName -Descending |
            Select-Object -First 1
        if ($candidate) { return $candidate.FullName }
    }
    return $null
}

$signTool = Find-SignTool
if (-not $signTool) {
    throw "No se encontró signtool.exe. Instale Windows SDK o agregue signtool al PATH."
}

$files = Get-ChildItem -Path $publishDir -File |
    Where-Object { $_.Extension -in @(".exe", ".dll") }

if (-not $files -or $files.Count -eq 0) {
    throw "No hay binarios para firmar en $publishDir"
}

foreach ($file in $files) {
    Write-Host "Firmando $($file.Name)..."
    $signArgs = @(
        "sign",
        "/sha1", $CertThumbprint,
        "/s", "My",
        "/fd", "SHA256",
        "/d", "RunAsAdministrator",
        $file.FullName
    )
    if ($Timestamp) {
        $signArgs += @("/tr", $TimestampUrl, "/td", "SHA256")
    }

    & $signTool @signArgs
    if ($LASTEXITCODE -ne 0) {
        throw "signtool falló para $($file.FullName) con código $LASTEXITCODE"
    }
}

if (Test-Path $pendingFile) {
    Remove-Item $pendingFile -Force
}

# Verificar firma de cada binario.
foreach ($file in $files) {
    & $signTool verify /pa /q $file.FullName
    if ($LASTEXITCODE -ne 0) {
        throw "Verificación Authenticode falló para $($file.FullName)"
    }
}

# La firma cambia el hash de los binarios: regenerar el manifiesto.
$hashFile = Join-Path $publishDir "SHA256SUMS.txt"
$hashLines = Get-ChildItem -Path $publishDir -File |
    Where-Object { $_.Name -notin @("SHA256SUMS.txt", "BUILD-INFO.json", "SIGNING_PENDING.txt") } |
    Sort-Object Name |
    ForEach-Object {
        $hash = (Get-FileHash -Path $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        "$hash  $($_.Name)"
    }
$hashLines | Set-Content -Path $hashFile -Encoding UTF8

# Actualizar BUILD-INFO.json sin secretos.
$infoPath = Join-Path $publishDir "BUILD-INFO.json"
if (Test-Path $infoPath) {
    $info = Get-Content $infoPath -Raw | ConvertFrom-Json
    $info.signed = $true
    $info.signingNote = "Firmado con el certificado configurado."
    $info | ConvertTo-Json -Depth 5 | Set-Content $infoPath -Encoding UTF8
}

Write-Host "Firma completada y verificada."
