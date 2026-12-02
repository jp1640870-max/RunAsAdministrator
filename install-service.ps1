# Script de instalación del servicio RunAsAdministrator en ruta protegida
param(
    [string]$BinPath = "C:\Program Files\RunAsAdministrator\RunAsAdministrator.exe"
)

Write-Host "Instalando el servicio desde: $BinPath"
try {
    # Verificar que el binario existe
    if (!(Test-Path $BinPath)) {
        Write-Error "El archivo no existe: $BinPath"
        exit 1
    }
    
    # Crear el servicio en la nueva ubicación protegida
    $result = sc.exe create RunAsAdministratorService binPath= """$BinPath"" --service" start= auto type= own
    Write-Host "Resultado de creación del servicio: $result"
    
    # Iniciar el servicio
    $startResult = sc.exe start RunAsAdministratorService
    Write-Host "Resultado de inicio del servicio: $startResult"
    
    Write-Host "Servicio instalado y arrancado correctamente desde ruta protegida."
} catch {
    Write-Error "Error durante la instalación: $_"
}