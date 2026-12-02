# Fase 0 - Contención del servicio

## Instrucciones de ejecución

**Nota**: Los pasos siguientes requieren privilegios elevados (ejecutar como administrador).

### 1. Detener el servicio actual
Abre una consola con privilegios elevados y ejecuta:
```
sc.exe stop RunAsAdministratorService
```

### 2. Crear directorio protegido
En una consola con privilegios elevados:
```
mkdir "C:\Program Files\RunAsAdministrator"
```

### 3. Copiar binario al directorio protegido
```
copy "C:\Users\[USUARIO LOCAL ELIMINADO]\Documents\[RUTA LOCAL ELIMINADA]\RunAsAdministrator\RunAsAdministrator\bin\Release\net8.0-windows\win-x64\RunAsAdministrator.exe" "C:\Program Files\RunAsAdministrator\RunAsAdministrator.exe"
```

### 4. Establecer permisos correctos
En una consola con privilegios elevados:
```
icacls "C:\Program Files\RunAsAdministrator" /grant "SYSTEM:(OI)(CI)F" /T
icacls "C:\Program Files\RunAsAdministrator" /grant "BUILTIN\Administradores:(OI)(CI)F" /T
```

### 5. Reinstalar el servicio desde la ubicación protegida
```
sc.exe delete RunAsAdministratorService
sc.exe create RunAsAdministratorService binPath= "\"C:\Program Files\RunAsAdministrator\RunAsAdministrator.exe\" --service" start= auto type= own
sc.exe start RunAsAdministratorService
```

## Validación
Después de ejecutar los pasos anteriores, puedes verificar:
```
sc.exe qc RunAsAdministratorService
```

La salida debería mostrar:
- `NOMBRE_RUTA_BINARIO: "C:\Program Files\RunAsAdministrator\RunAsAdministrator.exe"`
- `TIPO_INICIO: 2 AUTO_START`
- `NOMBRE_INICIO_SERVICIO: LocalSystem`