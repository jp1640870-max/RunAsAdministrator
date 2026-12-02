# Empaquetado y despliegue local (Fase 8)

Este directorio contiene los scripts de empaquetado, firma, instalación, rollback y
desinstalación. **No se ejecutan automáticamente** y varios requieren una consola
elevada.

## Reglas

- El paquete es offline: no descarga dependencias ni certificados.
- La firma Authenticode queda pendiente. El equipo de ciberseguridad debe entregar
  el certificado y su thumbprint. Mientras no exista, `sign.ps1` deja constancia de
  que el paquete **no está firmado**; no simula una firma.
- La instalación solo copia binarios verificados por hash desde `artifacts/publish`.
- No se modifica App Control/SAC/WDAC desde estos scripts. El binario debe firmarse
  o quedar explícitamente permitido por la política de App Control del equipo.
- No se eliminan datos de auditoría salvo que se pase `-RemoveData` a
  `uninstall.ps1` y se confirme expresamente.

## Flujo previsto

```powershell
# 1. Compilar el paquete reproduciblemente.
.\packaging\build-package.ps1 -Configuration Release

# 2. Revisar SHA256SUMS.txt y BUILD-INFO.json.
Get-Content .\artifacts\publish\SHA256SUMS.txt

# 3. Firmar (cuando ciberseguridad entregue el certificado).
$env:RAS_SIGN_CERT_THUMBPRINT = "<thumbprint>"
.\packaging\sign.ps1 -Path .\artifacts\publish

# 3.1 Verificar el manifiesto (también lo hace install.ps1).
.\packaging\verify-package.ps1 -PublishDir .\artifacts\publish

# 4. Instalar desde una consola elevada.
.\packaging\install.ps1 -PublishDir .\artifacts\publish

# 4.1 Actualizar conservando backup de binarios.
.\packaging\upgrade.ps1 -PublishDir .\artifacts\publish

# 5. Verificar.
& "$env:ProgramFiles\RunAsAdministrator\RunAsAdministrator.exe" --status
& "$env:ProgramFiles\RunAsAdministrator\RunAsAdministrator.exe" --verify-policy "$env:ProgramData\RunAsAdministrator\policy.json"
```

## Firma pendiente

`sign.ps1` acepta `-CertThumbprint` o la variable `RAS_SIGN_CERT_THUMBPRINT`. Si no
hay certificado:

- escribe `SIGNING_PENDING.txt` en el directorio del paquete;
- devuelve código 0 para no bloquear el build;
- **no** marca el paquete como firmado.

Ese estado debe considerarse un **filler temporal**. La Fase 8 no se cierra hasta
que el binario esté firmado y App Control lo permita.

## App Control / SAC

Los scripts no tocan la política de App Control. El gate de la Fase 0/8 exige:

1. binario firmado por el certificado aprobado, o
2. regla explícita que permita el hash/firmante del binario;

y que el usuario estándar no pueda reemplazar el binario instalado.
