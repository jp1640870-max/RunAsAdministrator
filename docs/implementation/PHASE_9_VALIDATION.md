# Fase 9 — Validación y cutover

## Estado

La validación de código y de scripts avanzó; la validación operativa **no** puede
cerrarse en este host porque App Control/SAC bloquea los ensamblados sin firma.
No se declara cutover ni retiro de WPF.

## Ejecutado

| Comprobación | Comando | Resultado |
|---|---|---|
| Compilación Release | `dotnet build RunAsAdministrator.sln -c Release --nologo --no-incremental` | **0 errores** |
| Sintaxis de scripts | parser de PowerShell sobre `packaging/*.ps1` | **OK** en los scripts de `packaging/` |
| Pruebas unitarias | `dotnet test RunAsAdministrator.sln -c Release --no-build` | **9 correctas, 19 bloqueadas por SAC** al cargar `RunAsAdministrator.Core.dll` / `RunAsAdministrator.Agent.dll` (`0x800711C7`) |

No se ejecutaron: instalación, firma, servicio real, piloto, pruebas de
accesibilidad, DPI, rendimiento, comparación WPF/Rune ni rollback.

## Cobertura de código añadida

- `PolicyValidatorTests`: autorización por SID, args full-match, hash, ruta
  inmutable y generación de llaves.
- `AuditStoreTests`: retención de 90 días, mapeo SID/cuenta, CSV escapado,
  alertas de denegaciones/errores.
- `IpcProtocolTests`: roundtrip de `IpcEnvelope`, error sin payload, límite de
  trama y constantes de límites.
- `ArchitectureTests`: dependencias entre `Contracts`, `Core`, `Agent` y
  `Console`.

Resultado observado: las pruebas que solo cargan `Contracts` y las de arquitectura
pasan (9); las que cargan `Core` o `Agent` no se ejecutan porque App Control/SAC
bloquea esos ensamblados sin firma. No se interpreta como éxito de la funcionalidad
probada.

## Casos de abuso previstos

| Caso | Estado del código | Estado de prueba |
|---|---|---|
| Trama mayor al límite | `FrameProtocol` devuelve `null` | Test escrito; no ejecutado por SAC |
| Timeout de lectura/escritura | `FrameProtocol` cancela a los 10 s | Test no escrito; requiere integración |
| Cliente no administrador en pipe admin | token impersonado + `IsInRole(Administrator)` | Pendiente de prueba elevada |
| SID no autorizado | `PolicyValidator.VerifyUserSid` | Test escrito; no ejecutado |
| Reemplazo TOCTOU | `ExecutableLease` abierto antes de validar/lanzar | Pendiente de prueba real |
| Anti-rollback de política | **No implementado** (schema v1 compatible) | Pendiente Fase 3 |
| Expiración de política | **No implementado** | Pendiente Fase 3 |
| Fuzzing del protocolo | No ejecutado | Pendiente |

## Cutover

No se inicia el cutover. Requisitos previos:

1. certificado Authenticode entregado por ciberseguridad;
2. firma y verificación de binarios;
3. App Control/SAC permite el binario;
4. instalación limpia en un equipo de prueba;
5. pruebas de abuso y fuzzing del protocolo;
6. piloto y rollback probado;
7. comparación WPF vs Rune y sign-off.

WPF se mantiene. Rune no se introdujo todavía; por tanto no hay comparación de
accesibilidad, DPI ni rendimiento que evaluar.

## Rollback

`packaging/rollback.ps1` está preparado, pero **no se ejecutó**. El rollback
restaura solo binarios; no revierte políticas ni auditoría. Un rollback real debe
probarse en un equipo desechable antes del cutover.
