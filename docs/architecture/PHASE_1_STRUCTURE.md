# Fase 1 — Separación estructural

Estado: completada en código y validada con build + tests. No se publicó, firmó,
instaló ni modificó ningún servicio, ACL o archivo de `C:\Program Files`.

## Proyectos

| Proyecto | Responsabilidad | Referencias de proyecto |
| --- | --- | --- |
| `RunAsAdministrator.Contracts` | DTOs de política, mensajes y protocolo IPC | Ninguna |
| `RunAsAdministrator.Core` | Rutas, logging técnico, ACLs, validación, firma/verificación y lectura de política | `Contracts` |
| `RunAsAdministrator.Agent` | Servicio, pipe, ejecución/elevación, IFEO, llaves privadas, guardado de política y CLI | `Core`, `Contracts` |
| `RunAsAdministrator.Console` | Marcador de la futura consola WPF; aún sin UI real | `Contracts` |
| `RunAsAdministrator.Tests` | Tests de arquitectura y validación | `Contracts`, `Core`, `Agent`, `Console` |
| `RunAsAdministrator` | Host legacy de la UI WPF durante la transición | `Contracts`, `Core`, `Agent` |

## Cambios principales

- `PolicyDocument`, `PolicyApp`, `PipeRequest`, `PipeResponse` y `PipeProtocol`
  viven en `Contracts`, namespace `RunAsAdministrator.Contracts`.
- `AppPaths` y `AppLog` sustituyen el uso de `GlobalVars` dentro de `Core` y
  `Agent`. `GlobalVars` queda como fachada de compatibilidad para la UI legacy.
- `PolicyReader` (Core) solo carga y verifica. `PolicyStore` (Agent) firma y
  guarda. `PolicyKeyStore` (Agent) custodia la llave privada.
- `AdminGuard`, `ProtectedPaths`, `PolicyValidator`, `PolicySigner`,
  `PolicyPublicKey`, `Telemetry` y `RuntimeCompat` viven en `Core`.
- Servicio, pipe, `Elevator`, `ServiceCredentials`, `IfeoHelper`, `KeyGen`,
  `RunClient`, `PolicyStore` y `PolicyKeyStore` viven en `Agent`.
- `AgentCli` concentra los modos no visuales. El `Program` legacy solo abre la
  UI o delega en `AgentCli`.
- `Helper` y `SecurityHelper` permanecen en el host legacy por ser UI/AD.

## Validación ejecutada

- `dotnet build RunAsAdministrator.sln -c Release`: 0 errores.
- `dotnet test RunAsAdministrator.sln -c Release`: 17 tests superados, 0 fallos.
- Smoke test de `--verify-policy` en host legacy y agente: bloqueado por Smart
  App Control al cargar `RunAsAdministrator.Contracts.dll` sin firma
  (`0x800711C7`). No se desactivó ni modificó SAC.
- Arranque de la UI legacy: no ejecutado; requiere consentimiento UAC y no se
  solicitó intervención administrativa en esta fase.

Los tests de arquitectura leen metadatos PE en lugar de cargar los ensamblados
en el host de tests. Esto evita que Smart App Control bloquee la carga de
`RunAsAdministrator.Contracts.dll` sin firma en el directorio de pruebas. La
validación de arranque real de los ejecutables queda pendiente de firma
Authenticode o de una política SAC que permita el binario.

## Pendiente para fases posteriores

- Mover la UI real a `Console` cuando exista `AdminApi`; hoy `Console` solo
  referencia `Contracts`.
- Endurecer `AdminApi`, IPC versionado, validación por SID y límites/timeouts.
- Publicación reproducible, firma Authenticode, manifiesto, instalación, ACL y
  registro del servicio.
- Normalizar namespaces internos de `Agent` (`Service`, `Client`, `Core`) en una
  limpieza posterior; la separación efectiva ya está fijada por proyecto.
