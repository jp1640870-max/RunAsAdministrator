<#
.SYNOPSIS
  Utilidades compartidas por los scripts de tools/.
#>

function Find-RunAsAdministratorExe {
    <#
      Localiza RunAsAdministrator.exe (Release preferido, luego Debug).
      Si -Build y no se encuentra, compila el proyecto.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$RepoRoot,
        [switch]$Build
    )

    $candidates = @()
    foreach ($cfg in @("Release", "Debug")) {
        $dir = Join-Path $RepoRoot "RunAsAdministrator\bin\$cfg"
        if (Test-Path $dir) {
            $candidates += Get-ChildItem -Path $dir -Recurse -Filter RunAsAdministrator.exe -ErrorAction SilentlyContinue
        }
    }

    if ($candidates.Count -eq 0 -and $Build) {
        Write-Host "No se encontró binario; compilando Release..." -ForegroundColor Yellow
        Push-Location $RepoRoot
        try { dotnet build "RunAsAdministrator\RunAsAdministrator.csproj" -c Release -nologo | Out-Host }
        finally { Pop-Location }
        $dir = Join-Path $RepoRoot "RunAsAdministrator\bin\Release"
        if (Test-Path $dir) {
            $candidates += Get-ChildItem -Path $dir -Recurse -Filter RunAsAdministrator.exe -ErrorAction SilentlyContinue
        }
    }

    $exe = $candidates | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $exe) { return $null }
    return $exe.FullName
}

function Invoke-RunAsAdministrator {
    <#  Ejecuta el exe con argumentos, espera y devuelve el exit code.
        Entrecomilla los argumentos con espacios (Start-Process no lo hace). #>
    param(
        [Parameter(Mandatory = $true)][string]$Exe,
        [Parameter(Mandatory = $true)][string[]]$Arguments
    )
    $quoted = $Arguments | ForEach-Object {
        if ($null -eq $_) { '""' }
        elseif ($_ -match '\s') { '"' + ($_ -replace '"', '\"') + '"' }
        else { $_ }
    }
    $p = Start-Process -FilePath $Exe -ArgumentList $quoted -NoNewWindow -Wait -PassThru
    return $p.ExitCode
}
