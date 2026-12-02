# Fase 7 — Auditoría y operación local

## Implementado

- `RunAsAdministrator.Core/AuditStore.cs`
  - Lee y escribe sobre `telemetry.jsonl` (formato JSONL append-only existente).
  - Retención de **90 días** (`AuditStore.RetentionDays`).
  - Compactación al arrancar el servicio y cada 24 horas.
  - Paginación local (`ReadPage`) con límite máximo de 1.000 elementos.
  - Exportación CSV en memoria (`ExportCsv`).
  - Alertas locales de denegaciones y errores (`GetAlerts`).
  - No envía datos a ningún servicio externo.
- `RunAsAdministrator.Agent/AdminPipeServer.cs`
  - `getAudit`, `getAlerts`, `exportAuditCsv`.
  - Las operaciones administrativas se registran en auditoría.
  - El cliente debe ser administrador elevado; se comprueba sobre el token
    impersonado del pipe, no sobre el proceso del servicio.
- `RunAsAdministrator.Agent/AdminApiClient.cs`
  - Métodos `GetAuditAsync`, `GetAlertsAsync`, `ExportAuditCsvAsync`.
- `RunAsAdministrator.Agent/AgentCli.cs`
  - `--audit-list [offset] [limit]`
  - `--audit-export <destino.csv>`
  - `--audit-alerts`
  - Todos exigen elevación administrativa.
- `RunAsAdministrator.Agent/ElevateService.cs`
  - Compactación y temporizador de retención al arrancar/parar.
- `RunAsAdministrator.Tests/AuditStoreTests.cs`
  - Retención, mapeo SID/cuenta, CSV escapado y alertas.

## Propiedades de seguridad

- La auditoría no guarda argumentos en claro; solo el hash abreviado de los
  argumentos (`argsHash`) y un detalle sin secretos.
- Los errores visibles no incluyen credenciales ni argumentos.
- El archivo de auditoría se endurece con ACL de SYSTEM/Administradores.
- La exportación CSV la ejecuta el agente, no la UI, y requiere administrador.

## Estado de verificación

- Compilación Release: **0 errores**.
- Pruebas de auditoría: escritas, pero **no ejecutables en este host** porque
  App Control/SAC bloquea `RunAsAdministrator.Core.dll` sin firma
  (`0x800711C7`). No se declaran aprobadas.
- No se ejecutó el servicio real, ni la exportación desde una instalación
  elevada. Esa validación queda para el equipo con firma/permisos.

## Pendiente fuera de esta fase

- La UI Rune de auditoría (tabla, filtros de fecha/categoría/decisión/usuario,
  detalle y exportación simulada) pertenece a la Fase 1/6.
- La política de retención debe confirmarse contra los requisitos legales del
  equipo; el valor implementado es 90 días.
