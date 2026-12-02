# Fase 0 — Auditoría de compilación, publicación e instalación

**Fecha:** 2026-11-30  
**Repositorio:** `C:\Users\[USUARIO LOCAL ELIMINADO]\Documents\[RUTA LOCAL ELIMINADA]\RunAsAdministrator`  
**Rama / HEAD:** `master` / `067592e` — `v3.0.0: security hardening, whitelist firmada y frontera administrativa`  
**Equipo:** `DESKTOP-UVJ24JU`  
**Alcance:** auditoría de solo lectura del código, artefactos, configuración de publicación, servicio instalado y estado de seguridad local.  
**Restricciones respetadas:** no se desactivó ni modificó SAC/WDAC; no se eludió UAC; no se instaló, detuvo ni inició el servicio; no se copiaron binarios a `Program Files`; no se modificó la política local; no se hicieron cambios estructurales.

**Resultado:** Fase 0 de auditoría **completada**. El servicio **no es apto para operación** y no debe considerarse una instalación válida. Las causas están identificadas y las acciones de remediación están priorizadas al final de este documento.

---

## 1. Resumen ejecutivo

El servicio `RunAsAdministratorService` no arranca por dos causas independientes:

1. **Smart App Control bloquea el ejecutable no firmado.**
   - El evento SCM `7000` indica que una directiva de Control de aplicaciones bloqueó el archivo.
   - Code Integrity registró los eventos `3077` y `3033` para `C:\Program Files\RunAsAdministrator\RunAsAdministrator.exe`.
   - `Get-AuthenticodeSignature` devuelve `NotSigned`.
   - `VerifiedAndReputablePolicyState = 1`, lo que confirma que SAC está aplicando su política.

2. **La instalación en `C:\Program Files\RunAsAdministrator` está incompleta.**
   - Solo existe `RunAsAdministrator.exe` de **203,264 bytes**.
   - Faltan `RunAsAdministrator.dll` (384,000 bytes), `RunAsAdministrator.deps.json`, `RunAsAdministrator.runtimeconfig.json` y `RunAsAdministrator.dll.config`.
   - El hash del EXE instalado (`4A6C0C05A5A729D5246353D76BAFC5E8CF495EF5450FFA82457EC168DA0F0ECE`) coincide con el apphost del build de `bin\Release`, no con un publish single-file.
   - Aunque el archivo se firmara, el apphost no podría cargar la aplicación.

Además:

- El publish local existente es de **2026-10-08**, anterior al HEAD actual y al build del **2026-11-30**. Está desactualizado.
- Un publish nuevo generado durante esta auditoría en un directorio temporal confirma que el proyecto publica correctamente, pero el artefacto sigue **sin firmar**.
- El build actual es **framework-dependent**: requiere .NET 8 Desktop Runtime en el equipo destino.
- No existe firma Authenticode, pipeline de firma, manifiesto de artefactos ni hashes de release.
- No existe proyecto de tests.
- La UI, el servicio, el CLI y el shim viven en un único proyecto WPF `WinExe`.
- La UI administrativa puede firmar políticas y lanzar aplicaciones elevadas directamente, sin pasar por el servicio.
- El instalador oficial puede volver a instalar el servicio desde `bin`, no desde `Program Files`.
- El P0 original de “servicio ejecutándose desde una ruta escribible por el usuario” ya no está en el registro actual, pero la contención no está cerrada porque el instalador puede regresar a ese estado.

---

## 2. Arquitectura actual detectada

### 2.1 Solución y proyecto

Existe una sola solución y un solo proyecto:

- `RunAsAdministrator.sln`
- `RunAsAdministrator\RunAsAdministrator.csproj`

No existen:

- `RunAsAdministrator.Agent`
- `RunAsAdministrator.Console`
- `RunAsAdministrator.Contracts`
- `RunAsAdministrator.Core` como proyecto separado
- `AdminApi`
- Proyecto de tests
- Proyecto Rune

### 2.2 Configuración del proyecto

`RunAsAdministrator.csproj`:

| Propiedad | Valor |
|---|---|
| TargetFramework | `net8.0-windows` |
| OutputType | `WinExe` |
| UseWPF | `true` |
| UseWindowsForms | `true` |
| PublishSingleFile | `true` |
| SelfContained | `false` |
| RuntimeIdentifier | `win-x64` |
| IncludeNativeLibrariesForSelfExtract | `true` |
| PublishReadyToRun | `false` |
| SignAssembly | `False` |

El proyecto es una aplicación WPF/WinForms. El servicio Windows se hospeda dentro del mismo ejecutable mediante `--service`.

### 2.3 Modos del ejecutable

`Program.Main` concentra varios modos:

| Modo | Función |
|---|---|
| sin argumentos | UI WPF administrativa |
| `--service` | Servicio Windows `LocalSystem` |
| `--run <appId>` | Cliente CLI |
| `--shim <path.exe>` | Shim IFEO |
| `--install-service` | Registra el servicio |
| `--uninstall-service` | Elimina el servicio |
| `--gen-keypair` | Genera llaves de firma |
| `--sign-policy` | Firma política |
| `--verify-policy` | Verifica firma |
| `--apply-ifeo` | Registra IFEO |
| `--remove-ifeo` | Quita IFEO |
| `--configure-security` | Aplica ACLs |
| `--status` | Estado |
| `--pipe-foreground` | Pipe en primer plano para diagnóstico |
| `--check` | Diagnóstico de una app |

### 2.4 Servicio

`Service\ElevateService.cs`:

- `ServiceName = "RunAsAdministratorService"`
- `CanStop = true`
- `AutoLog = true`
- `OnStart` ejecuta:
  - `ProtectedPaths.EnsureDirectories()`
  - logging
  - `PipeServer.Start()`

El servicio no inicializa WPF explícitamente en `OnStart`. Sin embargo, el binario y el proyecto sí arrastran WPF, WinForms, MahApps y WindowsDesktop. La separación real no existe.

### 2.5 IPC

`Service\PipeServer.cs`:

- Pipe: `\\.\pipe\RunAsAdministratorElevate`
- ACL:
  - `SYSTEM`: FullControl
  - `Administradores`: FullControl
  - `Authenticated Users`: ReadWrite
- Identidad del solicitante por impersonación del pipe.
- Procesa una conexión a la vez.
- Sin timeout de conexión ni de lectura.
- `PipeProtocol.ReadMessage` acepta hasta **64 MB** por mensaje.

### 2.6 Elevación

`Core\Elevator.cs`:

1. Carga la política firmada.
2. Busca `appId`.
3. Valida ruta, hash, argumentos y usuario.
4. Carga credenciales DPAPI `LocalMachine`.
5. Lanza el proceso con `ProcessStartInfo` usando `Domain`, `UserName`, `Password`.
6. Puentea IFEO temporalmente.

No hay validación de sesión interactiva, integridad del token ni garantía de que la GUI aparezca en la sesión del solicitante.

### 2.7 Política y llaves

- Política: `%ProgramData%\RunAsAdministrator\policy.json`
- Firma: RSA-PSS SHA-256
- Llave pública embebida en `PolicyPublicKey`
- Llave privada: `%ProgramData%\RunAsAdministrator\config\policy_private.key`
- Protección: DPAPI `CurrentUser`
- Credenciales del servicio: DPAPI `LocalMachine`

### 2.8 UI actual

Las ventanas WPF acceden directamente a:

- `PolicyStore.TryLoadVerified`
- `PolicyStore.TrySaveSigned`
- `Elevator.ElevateApp`
- `ServiceCredentials.Save`
- `ServiceController`
- `RunLauncher("--install-service")`
- lectura directa de `telemetry.jsonl` y de los logs LiteDB

Esto contradice el objetivo de que la consola no sea autoridad de seguridad y que el agente sea el único punto de decisión.

---

## 3. Configuración de compilación

### 3.1 Build Release

Salida actual de `bin\Release\net8.0-windows\win-x64`:

| Archivo | Tamaño | Observación |
|---|---:|---|
| `RunAsAdministrator.exe` | 203,264 bytes | apphost, no single-file |
| `RunAsAdministrator.dll` | 384,000 bytes | ensamblado principal |
| `RunAsAdministrator.deps.json` | — | dependencias |
| `RunAsAdministrator.runtimeconfig.json` | — | runtime requerido |
| `RunAsAdministrator.dll.config` | — | binding redirects/config |
| DLLs de terceros | — | MahApps, ControlzEx, LiteDB, etc. |

`dotnet build` no genera un single-file. `PublishSingleFile` solo aplica a `dotnet publish`.

Validación ejecutada:

```text
dotnet build RunAsAdministrator\RunAsAdministrator.csproj -c Release --nologo
Compilación correcta.
0 Advertencia(s)
0 Errores
```

Una compilación exitosa no demuestra seguridad ni correctitud funcional.

### 3.2 Runtime requerido

`RunAsAdministrator.runtimeconfig.json` declara:

- `Microsoft.NETCore.App 8.0.0`
- `Microsoft.WindowsDesktop.App 8.0.0`

En el equipo de desarrollo está instalado:

- .NET SDK 8.0.425
- `Microsoft.NETCore.App 8.0.31`
- `Microsoft.WindowsDesktop.App 8.0.31`

El publish es `--self-contained false`; por tanto, el equipo destino necesita **.NET 8 Desktop Runtime**.

### 3.3 Tests

No existe proyecto de tests. CI compila y publica, pero no ejecuta pruebas.

---

## 4. Configuración de publicación

### 4.1 Publish local existente

Ruta:

`RunAsAdministrator\bin\Release\net8.0-windows\win-x64\publish\`

Contenido:

| Archivo | Tamaño | Fecha |
|---|---:|---|
| `RunAsAdministrator.exe` | 25,266,106 bytes | 2026-10-08 |
| `RunAsAdministrator.dll.config` | 1,893 bytes | 2026-10-07 |
| `RunAsAdministrator.pdb` | 37,780 bytes | 2026-10-08 |

Características:

- Single-file.
- Framework-dependent.
- `FileVersion 3.0.0`.
- `NotSigned`.
- SHA-256: `0E954AA6930396A7CCA33E4719D0271647197B1FD6906ADE29734F60FED5DC96`.

### 4.2 Publish nuevo de validación

Para verificar que el código actual publica, se generó un publish en un directorio temporal fuera del repositorio:

```text
dotnet publish RunAsAdministrator\RunAsAdministrator.csproj -c Release -r win-x64 `
  --self-contained false -p:PublishSingleFile=true `
  -p:IncludeNativeLibrariesForSelfExtract=true `
  -p:DebugType=None -p:DebugSymbols=false -o <temp>
```

Resultado:

| Dato | Valor |
|---|---|
| Archivo | `RunAsAdministrator.exe` |
| Tamaño | 25,335,802 bytes |
| FileVersion | 3.0.0 |
| Fecha | 2026-11-30 |
| Firma | `NotSigned` |
| SHA-256 | `F8E25415C29CA7108B6E6A836AE8EFCE2E832BF57E7774BA810227FCBF30342C` |

El publish funciona, pero **no está firmado** y no se instaló.

### 4.3 Problema de vigencia

El publish local del repositorio es del **8 de octubre de 2026**. El HEAD actual es del **27 de noviembre de 2026** y el build Release es del **30 de noviembre de 2026**. El publish local está desactualizado y no debe usarse como artefacto de release.

### 4.4 CI/CD

`.github/workflows/ci.yml`:

- Build Debug.
- Publish Release con:
  - `--self-contained false`
  - `-p:PublishSingleFile=true`
- Verifica que exista el EXE y que no haya DLLs en publish.
- Sube solo `RunAsAdministrator.exe`.
- No ejecuta tests.
- No firma.
- No genera hashes ni manifiesto.

`.github/workflows/release.yml`:

- Publish single-file.
- Crea ZIP con **solo el EXE**.
- No incluye `RunAsAdministrator.dll.config` ni PDB.
- No firma.
- No verifica Authenticode.
- No genera manifiesto de artefactos.

### 4.5 Riesgo de empaquetado

El ZIP de release omite `RunAsAdministrator.dll.config`. Hay que verificar si alguna dependencia lo necesita; si no, documentar por qué se excluye. También falta un manifiesto con versión, commit, hash y resultado de firma.

---

## 5. Dependencias reales

### 5.1 Runtime

- .NET 8 Desktop Runtime.
- Windows x64.
- WPF/WinForms/WindowsDesktop para la UI.
- Servicio Windows.

### 5.2 Dependencias gestionadas relevantes

- MahApps.Metro
- ControlzEx
- LiteDB
- Serilog.Sinks.LiteDB
- Config.Net.Json
- Newtonsoft.Json
- Microsoft.Win32.TaskScheduler
- UACHelper
- System.DirectoryServices
- System.ServiceProcess.ServiceController
- Microsoft.Windows.Compatibility
- System.IO.FileSystem.AccessControl
- Microsoft.Win32.Registry.AccessControl

### 5.3 Dependencias del agente

El agente necesita, como mínimo:

- `System.ServiceProcess.ServiceController`
- Named Pipes
- ACL/identidad Windows
- DPAPI
- RSA
- JSON
- logging/auditoría

No necesita WPF, WinForms, MahApps ni ControlzEx. Hoy los arrastra por estar en el mismo proyecto.

### 5.4 Dependencias potencialmente innecesarias

- `Newtonsoft.Json` no aparece usado en el código actual.
- `TaskScheduler` aparece solo como `System.Threading.Tasks.TaskScheduler`, no como el paquete `TaskScheduler`.
- `System.DirectoryServices` y `System.Drawing` aparecen solo en `Core\Helper.cs` y recursos de UI.

No se eliminaron en esta fase; deben validarse con compilación y pruebas antes de retirarlas.

---

## 6. Estado del servicio y causa raíz

### 6.1 Registro actual

`sc.exe qc RunAsAdministratorService`:

| Campo | Valor |
|---|---|
| Tipo | `WIN32_OWN_PROCESS` |
| Inicio | `AUTO_START` |
| Cuenta | `LocalSystem` |
| binPath | `"C:\Program Files\RunAsAdministrator\RunAsAdministrator.exe" --service` |
| Estado | `STOPPED` |

### 6.2 Contenido de Program Files

`C:\Program Files\RunAsAdministrator\` contiene únicamente:

- `RunAsAdministrator.exe` — 203,264 bytes
- Fecha: 2026-11-30 16:23:49

Faltan:

- `RunAsAdministrator.dll`
- `RunAsAdministrator.deps.json`
- `RunAsAdministrator.runtimeconfig.json`
- `RunAsAdministrator.dll.config`
- Dependencias de terceros

### 6.3 Eventos

- SCM `7000`: el servicio no pudo iniciarse porque una directiva de Control de aplicaciones bloqueó el archivo.
- Code Integrity `3077`: `services.exe` intentó cargar `C:\Program Files\RunAsAdministrator\RunAsAdministrator.exe`; no cumple el nivel de firma empresarial.
- Code Integrity `3033`: mismo bloqueo.
- SAC: `VerifiedAndReputablePolicyState = 1`.

### 6.4 Causas independientes

1. **SAC bloquea el EXE no firmado.**
2. **La instalación está incompleta**: aunque se firmara, faltan DLL, deps y runtimeconfig.
3. **El instalador puede generar un binPath incorrecto**:
   - `Program.InstallService` usa `sc create ... binPath= {binPath}` con quoting insuficiente.
   - `Environment.ProcessPath` puede ser `dotnet.exe` si la UI se lanzó con `dotnet`.
   - El error `1639` observado es consistente con un problema de sintaxis/quoting de `sc.exe`.
4. **El script oficial instala desde `bin`**:
   - `tools\install-service.ps1` usa `Find-RunAsAdministratorExe`, que busca en `bin\Release` o `bin\Debug`.
   - No copia a Program Files.
   - No verifica firma ni hash del artefacto.
   - No aplica ACL al directorio de instalación.

### 6.5 Estado del P0 original

El P0 original era que el servicio apuntaba a una ruta escribible por el usuario. **El registro actual ya no lo hace**: apunta a Program Files y la ACL de esa carpeta concede a `BUILTIN\Usuarios` solo lectura/ejecución.

Pero la contención no está cerrada porque:

- el binario es incompleto;
- no está firmado;
- el instalador oficial puede volver a instalar desde `bin`;
- no hay contrato de despliegue que impida ese estado.

---

## 7. Problemas de seguridad

| ID | Severidad | Hallazgo | Impacto |
|---|---|---|---|
| S0-01 | P0 | Servicio no arranca por SAC + artefacto incompleto | No hay agente operativo |
| S0-02 | P1 | Sin firma Authenticode ni pipeline de firma | SAC bloquea; no hay cadena de confianza |
| S0-03 | P1 | Instalador puede instalar desde `bin` | Regresión al P0 de ruta escribible |
| S0-04 | P1 | `sc create` con quoting incorrecto y caso `dotnet.exe` | Instalación falla o registra binPath inválido |
| S0-05 | P1 | UI puede firmar políticas y elevar apps directamente | La consola es una segunda autoridad |
| S0-06 | P1 | Agente acoplado a WPF/WindowsDesktop en un solo WinExe | Dependencias innecesarias y superficie mayor |
| S0-07 | P1 | Política no valida Authenticode/publisher | Solo ruta + hash; no hay identidad del editor |
| S0-08 | P1 | `AllowedRoots` incluye `%SystemRoot%`, incluido `C:\Windows\Temp` | TOCTOU con ruta escribible por usuarios |
| S0-09 | P1 | Autorización por nombre de cuenta, no por SID | Suplantación/ambigüedad de dominio |
| S0-10 | P1 | Pipe acepta Authenticated Users, sin timeout, 64 MB, procesamiento secuencial | DoS local y bloqueo del agente |
| S0-11 | P1 | Credenciales administrativas compartidas con DPAPI LocalMachine | Cualquier admin/SYSTEM puede recuperarlas |
| S0-12 | P1 | `ProcessStartInfo` con credenciales no garantiza sesión interactiva | GUI en Session 0 o comportamiento incorrecto |
| S0-13 | P1 | IFEO es mecanismo principal y se elimina/restaura temporalmente | Race/crash; EDR lo puede bloquear |
| S0-14 | P1 | Política sin anti-rollback ni expiración | Replay de política antigua firmada |
| S0-15 | P1 | Llave privada en el endpoint y accesible desde la UI | La consola custodia la llave que no debería |
| S0-16 | P2 | Auditoría append-only sin tamper-evidence ni retención de 90 días | Integridad/retención no demostradas |
| S0-17 | P2 | `C:\Windows\System32\Get-Service` vacío | Rompe el cmdlet `Get-Service` |
| S0-18 | P2 | Política de prueba con `SystemPropertiesAdvanced` | No debe quedar en producción |
| S0-19 | P2 | Sin tests; publish stale; ZIP sin config; scripts untracked con falsos positivos | Calidad y reproducibilidad insuficientes |

### 7.1 Detalle de los riesgos más importantes

**S0-08 — TOCTOU y `C:\Windows\Temp`**

`PolicyValidator` permite rutas bajo `%SystemRoot%`. `C:\Windows\Temp` está bajo esa raíz y su ACL permite crear/escribir a `BUILTIN\Usuarios`. Si una app aprobada se coloca ahí, un usuario podría sustituirla entre `VerifyHash` y `Process.Start`. La validación de ruta resuelve el symlink del archivo, pero no necesariamente junctions en directorios padre.

**S0-09 — Usuario por nombre**

`VerifyUser` compara `DOMINIO\usuario` o solo `usuario`. Una entrada sin dominio coincide con cualquier dominio que tenga el mismo nombre corto. Debe migrarse a SID.

**S0-10 — Pipe**

La ACL permite `Authenticated Users`. No hay timeout de conexión ni de lectura. Un cliente puede conectarse y no enviar nada, bloqueando el bucle secuencial. El límite de 64 MB es alto para un mensaje de control.

**S0-11/S0-12 — Credenciales y sesión**

`ServiceCredentials` usa DPAPI `LocalMachine`; cualquier admin/SYSTEM puede descifrar. `Elevator` usa `ProcessStartInfo` con `Domain/UserName/Password`, que no garantiza token elevado ni sesión interactiva del solicitante. El target exige eliminar credenciales compartidas y validar la sesión.

**S0-13 — IFEO**

IFEO se usa como mecanismo principal. `LaunchBypassingIfeo` elimina temporalmente `Debugger` y lo restaura. Un crash entre ambos pasos deja IFEO inconsistente. Además, EDR puede marcarlo como persistencia.

**S0-14 — Anti-rollback**

`PolicyStore.TryLoadVerified` verifica la firma, pero no compara versión, fecha ni estado anterior. Una política antigua firmada puede reutilizarse.

**S0-15 — Llave privada**

`PolicyKeyStore` protege la llave con DPAPI `CurrentUser`, pero vive en el endpoint y la UI puede cargarla para firmar. El target dice que la consola no debe almacenar claves privadas.

---

## 8. Estado de permisos y artefactos locales

### 8.1 `C:\Program Files\RunAsAdministrator`

- Propietario: `BUILTIN\Administradores`
- `SYSTEM`: FullControl
- `BUILTIN\Administradores`: FullControl
- `BUILTIN\Usuarios`: ReadAndExecute
- No hay escritura para usuarios estándar.

La ACL es correcta, pero el contenido está incompleto.

### 8.2 `C:\ProgramData\RunAsAdministrator`

- Propietario: `SYSTEM`
- `SYSTEM`: FullControl
- `BUILTIN\Administradores`: FullControl
- `BUILTIN\Usuarios`: ReadAndExecute

`policy.json` es legible por Users; `config`, `logs`, `audit` y `state` no son enumerables sin elevación. La lectura de `policy.json` por Users sigue siendo necesaria para el shim actual, pero contradice el objetivo de que el usuario estándar no consulte políticas.

### 8.3 Política local

`C:\ProgramData\RunAsAdministrator\policy.json` contiene una app de prueba:

- Nombre: `SystemPropertiesAdvanced (test)`
- Ruta: `C:\Windows\System32\SystemPropertiesAdvanced.exe`
- Usuario autorizado: `SDIGNA\[USUARIO LOCAL ELIMINADO]`
- `issuedBy`: `DESKTOP-UVJ24JU\soporte tecnico`
- `argsRegex`: vacío

No debe permanecer en producción.

### 8.4 Archivo accidental

`C:\Windows\System32\Get-Service` es un archivo vacío de 0 bytes. Su existencia hace que `Get-Service` se resuelva como documento en PowerShell y rompe el cmdlet. Debe eliminarse en una consola elevada después de confirmar que no pertenece a Windows.

### 8.5 Scripts untracked de fase 0

El árbol de trabajo contiene archivos no rastreados:

- `ROADMAP.MD` (vacío)
- `install-service.ps1`
- `phase0-instructions.md`
- `phase0-setup.ps1`
- `stop-service.ps1`

`phase0-setup.ps1` no usa `$ErrorActionPreference = 'Stop'` y anuncia éxito aunque `Remove-Item`, `New-Item`, `Get-Acl` o `Set-Acl` fallen. No debe usarse. Estos archivos no forman parte del entregable y deben descartarse o convertirse en herramientas revisadas antes de commit.

---

## 9. Qué cambios son imprescindibles antes de separar los proyectos

Antes de crear `Agent`, `Console`, `Contracts` y `Core`, hay que cerrar la base de publicación y confianza:

1. **Publicación reproducible**
   - Publicar desde un commit limpio.
   - Decidir `self-contained` vs `framework-dependent`.
   - Documentar el runtime requerido.
   - Generar hash y manifiesto del artefacto.

2. **Firma y confianza**
   - Firmar el binario y los artefactos aplicables con Authenticode.
   - Verificar la firma en CI.
   - Definir la estrategia de allowlist para SAC/WDAC sin desactivar SAC.
   - No afirmar que firmar solo el EXE basta.

3. **Instalación protegida**
   - Copiar el publish completo a `C:\Program Files\RunAsAdministrator`.
   - Aplicar ACL correcta.
   - Verificar hash/firma antes de instalar.
   - Registrar el servicio con binPath correcto.
   - Implementar rollback/reparación mínima.

4. **Corregir el instalador**
   - `Program.InstallService`: quoting de `sc.exe`, caso `dotnet.exe`, ruta explícita.
   - `tools\install-service.ps1`: no instalar desde `bin`; exigir artefacto publicado y verificado.
   - Añadir tests para el binPath generado.

5. **Eliminar artefactos accidentales**
   - `C:\Windows\System32\Get-Service` (archivo vacío).
   - Scripts untracked de fase 0 que imprimen éxito aunque fallen.
   - Política de prueba `SystemPropertiesAdvanced`.
   - `ROADMAP.MD` vacío o convertirlo en documento real.

6. **Cerrar la frontera de autoridad**
   - La UI no debe firmar políticas ni lanzar apps elevadas directamente.
   - La UI debe consumir un `AdminApi`.
   - El agente debe ser el único que autoriza y ejecuta.
   - El shim no debe leer `policy.json`; la resolución debe ocurrir en el agente.

7. **Pruebas mínimas**
   - Instalación/desinstalación.
   - Quoting de `sc create`.
   - Validación de rutas y TOCTOU.
   - Autorización por SID.
   - Límites/timeouts del pipe.
   - Anti-rollback de política.
   - Firma/verificación de artefactos.

---

## 10. Plan de implementación propuesto

### P0-1 — Contención inmediata

**Objetivo:** dejar el equipo en un estado seguro y comprensible.

**Acciones:**
- Mantener el servicio detenido hasta tener un artefacto firmado y completo.
- Eliminar `C:\Windows\System32\Get-Service`.
- Retirar o completar la instalación incompleta de Program Files.
- No usar `phase0-setup.ps1`.
- No desactivar SAC.

**Archivos/ubicaciones:**
- `C:\Windows\System32\Get-Service`
- `C:\Program Files\RunAsAdministrator\`
- `phase0-setup.ps1`, `phase0-instructions.md`, `stop-service.ps1`, `install-service.ps1` (untracked)

**Criterio de salida:** no hay archivos accidentales; el servicio no está en un estado engañoso.

---

### P0-2 — Publicación reproducible

**Objetivo:** generar un artefacto completo, verificable y vigente.

**Acciones:**
- Ejecutar `dotnet publish` desde HEAD limpio.
- Decidir `SelfContained` y documentarlo.
- Generar `SHA256SUMS` y manifiesto con commit/versión/fecha.
- Publicar el artefacto en CI.

**Archivos:**
- `RunAsAdministrator\RunAsAdministrator.csproj`
- `.github\workflows\ci.yml`
- `.github\workflows\release.yml`
- nuevo `docs\deployment\PUBLISHING.md`

**Criterio de salida:** el publish contiene todo lo necesario y su hash queda registrado.

---

### P0-3 — Instalación protegida

**Objetivo:** instalar solo desde un artefacto verificado en una ruta protegida.

**Acciones:**
- Copiar el publish completo a `C:\Program Files\RunAsAdministrator`.
- Aplicar ACL `SYSTEM/Administradores Full`, `Usuarios Read+Execute`.
- Verificar firma/hash antes de copiar.
- Registrar el servicio con binPath correcto.
- Añadir rollback si falla el arranque.

**Archivos:**
- `tools\install-service.ps1`
- `tools\_common.ps1`
- `RunAsAdministrator\Program.cs` (`InstallService`, `RunSc`)
- nuevo `tools\install-protected.ps1` o equivalente

**Criterio de salida:** `sc qc` apunta a Program Files y el servicio arranca.

---

### P0-4 — Firma y allowlist

**Objetivo:** operar en equipos con SAC/WDAC sin eludir controles.

**Acciones:**
- Definir certificado/identidad de firma.
- Firmar el EXE y artefactos aplicables.
- Timestamp.
- Verificar `Get-AuthenticodeSignature`.
- Documentar la estrategia de allowlist aprobada por la organización.

**Archivos:**
- nuevo `docs\security\CODE_SIGNING.md`
- `.github\workflows\release.yml`
- pipeline de firma

**Criterio de salida:** el artefacto está firmado y SAC no lo bloquea.

---

### P0-5 — Pruebas y verificación

**Objetivo:** demostrar que la instalación y la autorización funcionan.

**Acciones:**
- Crear proyecto de tests.
- Probar `InstallService` con rutas con espacios.
- Probar `dotnet.exe` como host.
- Probar rutas no inmutables y TOCTOU.
- Probar SID vs nombre.
- Probar timeouts y tamaños del pipe.
- Probar anti-rollback.
- Verificar `--status`, `--verify-policy`, `sc query` y Event Log.

**Archivos:**
- nuevo `tests\RunAsAdministrator.Tests\`
- `RunAsAdministrator\Program.cs`
- `RunAsAdministrator\Core\PolicyValidator.cs`
- `RunAsAdministrator\Service\PipeServer.cs`
- `RunAsAdministrator\Core\PolicyStore.cs`

**Criterio de salida:** tests verdes y evidencia de arranque real.

---

## 11. Criterios de salida de Fase 0

Fase 0 de auditoría se considera cerrada con este documento. La remediación administrativa queda pendiente y no se ejecutó por falta de elevación.

Para considerar cerrada la **remediación** de Fase 0:

- [ ] El publish se genera desde HEAD limpio y es reproducible.
- [ ] El artefacto contiene todos los archivos necesarios.
- [ ] El artefacto está firmado y `Get-AuthenticodeSignature` devuelve `Valid`.
- [ ] SAC no bloquea el artefacto.
- [ ] `C:\Program Files\RunAsAdministrator` contiene el publish completo.
- [ ] La ACL de Program Files no permite escritura a usuarios estándar.
- [ ] `sc qc` apunta a Program Files.
- [ ] `sc query` devuelve `RUNNING`.
- [ ] `--status` y `--verify-policy` funcionan desde la ruta protegida.
- [ ] El instalador no puede instalar desde `bin`.
- [ ] El error `1639` está corregido y probado.
- [ ] `C:\Windows\System32\Get-Service` fue eliminado.
- [ ] La política de prueba fue retirada.
- [ ] Hay tests mínimos de instalación, rutas, SID y pipe.
- [ ] No hay binarios sin firmar en el artefacto de release.

---

## 12. Evidencia recolectada

| Verificación | Resultado |
|---|---|
| `git status` | Solo archivos untracked de fase 0 |
| `dotnet build -c Release` | 0 errores, 0 advertencias |
| `dotnet publish` a temporal | Genera EXE single-file de 25,335,802 bytes |
| Firma del publish nuevo | `NotSigned` |
| SHA-256 publish nuevo | `F8E25415C29CA7108B6E6A836AE8EFCE2E832BF57E7774BA810227FCBF30342C` |
| Publish local | 25,266,106 bytes; 2026-10-08; SHA-256 `0E954AA6...` |
| `sc qc` | binPath Program Files; LocalSystem; AUTO_START |
| `sc query` | `STOPPED` |
| SCM `7000` | Control de aplicaciones bloqueó el archivo |
| Code Integrity `3077/3033` | Firma empresarial insuficiente |
| SAC | `VerifiedAndReputablePolicyState=1` |
| Authenticode Program Files | `NotSigned` |
| Program Files | Solo EXE de 203,264 bytes |
| Faltantes | DLL, deps, runtimeconfig, dll.config |
| Hash Program Files | `4A6C0C05...` = apphost build |
| Hash publish local | `0E954AA6...` |
| Build Release | DLL 384,000 bytes; 2026-11-30 |
| Runtime | .NET 8.0.31 Desktop instalado |
| ACL Program Files | Users Read+Execute; sin escritura |
| ACL ProgramData | Root/policy Users Read; config inaccesible |
| `C:\Windows\System32\Get-Service` | Archivo vacío de 0 bytes |
| `policy.json` | App de prueba `SystemPropertiesAdvanced` |
| CI | Build/publish; sin tests; sin firma |
| Release | ZIP solo EXE; sin manifiesto |
| `tools\install-service.ps1` | Instala desde `bin` |
| `Program.InstallService` | Quoting `sc create` y `Environment.ProcessPath` |

---

## 13. Limitaciones de esta auditoría

- No se detuvo ni inició el servicio.
- No se instaló ni copió nada a `Program Files`.
- No se desactivó ni modificó SAC/WDAC.
- No se verificó la firma de `policy.json`; el binario está bloqueado por SAC.
- No se pudo enumerar la ACL exacta de `config`, `audit`, `logs` y `state` sin elevación.
- No se verificó si `RunAsAdministrator.dll.config` es necesario en runtime.
- No se probó el publish single-file en un equipo limpio.
- No se revisó exhaustivamente todo el código; el foco fue Fase 0.
- No se evaluó Rune, DPI, accesibilidad ni empaquetado; corresponden a fases posteriores.

---

## 14. Recomendación

**No avanzar a Fase 1 todavía.** Primero hay que cerrar P0-1 a P0-5: publicación reproducible, firma, instalación protegida, corrección del instalador y pruebas. La separación de proyectos debe hacerse sobre una base que ya arranque, se instale de forma verificable y no dependa de un artefacto incompleto o de una ruta no protegida.

Tampoco se debe:

- desactivar Smart App Control;
- usar el publish del 8 de octubre;
- usar `phase0-setup.ps1`;
- instalar desde `bin`;
- dejar la política de prueba;
- dejar `C:\Windows\System32\Get-Service`.

---

## 15. Conclusión de Fase 0

La Fase 0 de **auditoría y diagnóstico** está completada. Se determinó:

- cómo está construida la solución;
- cómo se ejecuta el servicio;
- que consola y servicio están acoplados;
- qué dependencias necesita realmente el agente;
- cómo debe publicarse correctamente;
- qué impide actualmente que el servicio arranque;
- qué riesgos de seguridad siguen presentes;
- qué cambios son imprescindibles antes de separar los proyectos.

La ejecución de las acciones que requieren privilegios administrativos queda fuera de este entregable y debe realizarse en una consola elevada, con autorización explícita y verificando el resultado antes de continuar.
