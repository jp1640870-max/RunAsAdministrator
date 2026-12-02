# Fase 0 - Contención del servicio actual
Write-Host "Iniciando fase 0 de contención..."

# Detener el servicio si está en ejecución
Write-Host "Deteniendo el servicio RunAsAdministratorService..."
try {
    Stop-Service -Name "RunAsAdministratorService" -Force -ErrorAction Stop
    Write-Host "Servicio detenido correctamente"
} catch {
    Write-Host "No se pudo detener el servicio: $_"
}

# Eliminar el archivo de binario viejo si existe
$oldExePath = "C:\Users\[USUARIO LOCAL ELIMINADO]\Documents\[RUTA LOCAL ELIMINADA]\RunAsAdministrator\RunAsAdministrator\bin\Debug\net8.0-windows\win-x64\RunAsAdministrator.exe"
if (Test-Path $oldExePath) {
    Remove-Item $oldExePath -Force
    Write-Host "Archivo viejo eliminado"
}

# Crear directorio protegido para el nuevo binario
$protectedDir = "C:\Program Files\RunAsAdministrator"
if (!(Test-Path $protectedDir)) {
    New-Item -ItemType Directory -Path $protectedDir -Force
    Write-Host "Directorio protegido creado"
}

# Establecer permisos correctos en el directorio
$acl = Get-Acl $protectedDir
$rule = New-Object System.Security.AccessControl.FileSystemAccessRule("SYSTEM", "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")
$acl.SetAccessRule($rule)
$rule = New-Object System.Security.AccessControl.FileSystemAccessRule("BUILTIN\Administradores", "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")
$acl.SetAccessRule($rule)
Set-Acl $protectedDir $acl
Write-Host "Permisos protegidos aplicados"

# Copiar el binario al directorio protegido (aqui se usaría el binario compilado real)
Write-Host "Fase 0 completada. Copie el binario compilado a: $protectedDir\RunAsAdministrator.exe"

# Nota: La instalación del servicio requiere privilegios elevados
# Ejecute manualmente: sc.exe create RunAsAdministratorService binPath= "\"C:\Program Files\RunAsAdministrator\RunAsAdministrator.exe\" --service" start= auto type= own