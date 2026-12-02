# Fase 8 — Empaquetado y despliegue

## Artefactos

- `packaging/build-package.ps1`: publica el proyecto principal en
  `artifacts/publish`, genera `SHA256SUMS.txt`, `BUILD-INFO.json` y deja
  `SIGNING_PENDING.txt`.
- `packaging/verify-package.ps1`: verifica el manifiesto de hashes.
- `packaging/sign.ps1`: firma Authenticode si existe certificado; si no,
  escribe `SIGNING_PENDING.txt` y **no simula** la firma.
- `packaging/install.ps1`: instalación elevada en `C:\Program Files\RunAsAdministrator`,
  ACL restrictivas, registro del servicio con `binPath` correctamente citado.
- `packaging/upgrade.ps1`: crea backup de binarios y ejecuta la instalación.
- `packaging/rollback.ps1`: restaura un backup de binarios y reinicia el servicio.
- `packaging/uninstall.ps1`: retira servicio y binarios; conserva datos salvo
  `-RemoveData`.

## Firma

El certificado Authenticode **no está disponible**. El filler es explícito:

- `sign.ps1` sin `-CertThumbprint` / `RAS_SIGN_CERT_THUMBPRINT` deja
  `SIGNING_PENDING.txt`;
- `BUILD-INFO.json` queda con `signed: false`;
- no se marca ningún binario como firmado.

Cuando ciberseguridad entregue el certificado:

```powershell
$env:RAS_SIGN_CERT_THUMBPRINT = "<thumbprint>"
.\packaging\sign.ps1 -Path .\artifacts\publish
```

Sin `-Timestamp` no se consulta ninguna URL; el paquete puede firmarse offline.

## App Control / SAC / WDAC

Los scripts **no** modifican la política de App Control. El gate sigue abierto:

1. el binario debe estar firmado por el certificado aprobado, o
2. debe existir una regla explícita que permita su hash/firmante;

y el usuario estándar no debe poder reemplazar el binario instalado.

## Estado de ejecución

- Scripts creados y validados sintácticamente con el parser de PowerShell.
- **No** se ejecutaron `build-package.ps1`, `sign.ps1`, `install.ps1`,
  `upgrade.ps1`, `rollback.ps1` ni `uninstall.ps1`.
- No se modificaron servicios, ACLs, Program Files ni App Control.
- La instalación limpia en Windows 10/11 sigue pendiente de autorización
  administrativa y de firma.

## Notas de compatibilidad

- El paquete actual publica la aplicación WPF existente porque la consola Rune
  todavía no reemplaza la UI.
- El servicio arranca el pipe legacy además de `Elevation.v1` y `Admin.v1`
  durante la migración.
- El rollback solo restaura binarios; no revierte políticas ni auditoría.
