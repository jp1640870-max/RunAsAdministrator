# Workflow de elevación controlada (features B1–B5)

Documento operativo del sistema de **whitelist firmada** que permite a los
desarrolladores ejecutar aplicaciones aprobadas con privilegios elevados **sin
interacción** (sin UAC, sin abrir la herramienta), mientras que solo TI puede
**aprobar**, **quitar** y **auditar** esas aplicaciones.

> Estado: implementación de referencia (v3.0.0). Antes de producción, coordinar
> con Seguridad el uso de IFEO (ver §7) y revisar el primitivo de elevación (§8).

---

## 1. Modelo de confianza y actores

| Actor             | Qué puede hacer | Cómo |
|-------------------|-----------------|------|
|*Desarrollador*    | Ejecutar como admin solo apps aprobadas, con "0 interacción". NO puede aprobar ni modificar la política. | Lanza la app desde terminal o acceso directo → el sistema la eleva en segundo plano. |
|*Servicio (SYSTEM)*| Fuente de verdad. Valida y eleva. | `RunAsAdministrator.exe --service` (arranque automático). |
|*TI / Admin*       | Aprobar/quitar apps, firmar la política, instalar el servicio, auditar. | Herramienta WPF (requiere admin/UAC) + scripts de `tools/`. |

**Principios:**

- Un solo binario (`RunAsAdministrator.exe`) con varios modos.
- La **política está firmada** (B3): aunque alguien la edite a mano, el launcher
  la **rechaza**. No hay forma de aprobar una app sin la llave privada.
- Toda elevación pasa por el "servicio", que conoce la "identidad real" del
  que pide (impersonación del named pipe) — nunca confía en datos del cliente.
- Todo intento (aprobado o denegado) genera Telemetria (B5) y queda en el
  registro de auditoria (B4).

---

## 2. Arquitectura

```
Ejemplo:
 Desarrollador ejecuta erp.exe (desde la terminal o acceso directo)
        │
        ▼
 [IFEO] HKLM\...\Image File Execution Options\erp.exe  ->  "RunAsAdministrator.exe --shim"
        │
        ▼
 RunAsAdministrator.exe --shim "C:\...\erp.exe" <args>      (corre como el Dev)
        │  named pipe (mensaje JSON {appId/path, args})
        ▼
 RunAsAdministrator.exe --service   (SYSTEM)  ── impersona al cliente → identidad REAL
        │
        ├─ 1. Carga policy.json y verifica FIRMA (llave pública embebida)   [B3]
        ├─ 2. Resuelve la app por ruta (appId)
        ├─ 3. Valida: ruta inmutable → SHA-256 → argsRegex → users[]         [B2]
        ├─ 4. Telemetría (ok/deny) + log                                     [B5]
        └─ 5. Lanza la app con credenciales elevadas, puenteando IFEO
              (quita/restaura "Debugger" bajo mutex global → evita recursión)
        │
        ▼
 erp.exe corre ELEVADO, transparente para el Dev
```

Modos del binario (`Program.cs`):

| Modo                                              | Uso                                                  |
|---------------------------------------------------|------------------------------------------------------|
| *(sin args)*                                      | UI WPF de TI (Policy / Audit). Requiere admin.       |
| `--service`                                       | Servicio de Windows (SYSTEM, escucha el named pipe). |
| `--run <appId> [args]`                            | Cliente CLI del Dev (sin UI, sin privilegios).       |
| `--shim <path.exe> [args]`                        | Shim invocado por IFEO (transparente).               |
| `--install-service` / `--uninstall-service`       | Alta/baja del servicio (admin).                      |
| `--gen-keypair [srcRoot]`                         | Genera el par de llaves de firma (B3).               |
| `--sign-policy <path>` / `--verify-policy <path>` | Firma / verifica la política (B3).                   |
| `--apply-ifeo` / `--remove-ifeo`                  | Registra / limpia el enrutamiento IFEO.              |
| `--configure-security`                            | Crea/endurece ACLs de los almacenes locales (admin). |
| `--status`                                        | Estado de política/servicio/credenciales/IFEO (admin). |
| `--check <appId\|ruta> [args]`                    | Diagnóstico de validación de una app (admin).        |

Rutas de datos (todas machine-wide en `%ProgramData%\RunAsAdministrator\`):

| Archivo                     | Contenido                                                                    |
|-----------------------------|------------------------------------------------------------------------------|
| `policy.json`               | Política firmada (whitelist + asignaciones). Users: solo lectura.            |
| `config\policy_private.key` | Llave privada de firma (DPAPI CurrentUser). Solo SYSTEM/Admins.              |
| `config\service-cred.bin`   | Credenciales de elevación (DPAPI **LocalMachine**). Solo SYSTEM/Admins.      |
| `config\settings.json`      | Preferencias de la consola TI. Solo SYSTEM/Admins.                           |
| `logs\Logger_*.db`          | Logs técnicos Serilog/LiteDB. Solo SYSTEM/Admins.                            |
| `audit\telemetry.jsonl`     | Registro append-only de eventos (B5). Solo SYSTEM/Admins.                    |
| `state\runtime-compat.json` | Marcas "NO COMPATIBLE" detectadas en runtime (B5). Solo SYSTEM/Admins.       |
| `state\ifeo-registered.txt` | Imágenes actualmente enrutadas por IFEO (para limpieza). Solo SYSTEM/Admins. |

---

## 3. Puesta en marcha (una sola vez)

> Ejecutar en una consola *elevada* salvo donde se indique.

### 3.0 Endurecer los almacenes locales (T1)

```powershell
.\tools\install-service.ps1 -Build   # ya invoca --configure-security
# o, por separado:
RunAsAdministrator.exe --configure-security
```

Resultado:

- `config`, `logs`, `audit` y `state`: **SYSTEM + Administradores**, sin `Users`,
  con herencia deshabilitada y owner = cuenta elevada actual.
- `policy.json`: `Users` solo lectura mientras el shim resuelva rutas (T2 lo moverá al servicio).
- Los antiguos logs/settings de `C:\Users\Public\Documents\RunAsAdministrator` (y del fork `RunAsAdmin`) se migran y/o se cierran a `Users`.
- La consola WPF se relanza con **UAC** si no hay token elevado; no hay login propio.
- Verificación: `.\tools\test-security-baseline.ps1` (consola elevada).

### 3.1 Generar el par de llaves (B3)

```powershell
# Genera RSA-3072, guarda la privada (DPAPI) y reescribe Core\PolicyPublicKey.cs
.\tools\gen-keypair.ps1 -Build
# -> RECOMPILAR para embeber la nueva clave pública
dotnet build .\RunAsAdministrator\RunAsAdministrator.csproj -c Release
```

> La llave privada está protegida con DPAPI **CurrentUser**: debe generarla y
> usarla la MISMA cuenta que firma (por ejemplo `.\soporte tecnico`). Si se generó
> con otra cuenta, `PolicyWindow`/`--sign-policy` no podrán descifrarla; regenérela
> con la cuenta firmante y recompile.

### 3.2 Definir y firmar la política (B1/B3/B4)

Opción A — **UI de TI** (recomendada):

1. Ejecutar `RunAsAdministrator.exe` **como administrador**.
2. Botón **Policy** → **Agregar nueva** / **Examinar…** (calcula SHA-256), rellenar
   `argsRegex`, `Usuarios` (separados por `;`), marcar **NO COMPATIBLE** si aplica.
   **Aplicar cambios** y luego **Firmar y guardar (Sign & Save)**.
3. Botón **Policy → Registrar IFEO** (o `--apply-ifeo`).
4. Botón **Aplicar cambios**/**Servicio**: **Instalar servicio** y guardar
   **credenciales de elevación** (cuenta con derechos de admin que se usará para
   lanzar las apps).

Opción B — **CLI/plantilla**:

```powershell
copy .\policy\policy.example.json "$env:ProgramData\RunAsAdministrator\policy.json"
# editar y firmar:
.\tools\sign-policy.ps1       # firma %ProgramData%\RunAsAdministrator\policy.json
.\tools\sign-policy.ps1 -Verify
```

### 3.3 Credenciales de elevación

La cuenta indicada se guarda **cifrada con DPAPI LocalMachine** en
`config\service-cred.bin` (solo legible en esa máquina y por SYSTEM/admins).
Es la identidad con la que se ejecutarán las apps aprobadas.

> T1 aplica una DACL explícita a `config` y al archivo. No confíe en la herencia
> de `%ProgramData%`: `--configure-security` la deshabilita y verifica las rutas.

> Las credenciales antiguas en `Settings.json` usaban DPAPI **CurrentUser** y el
> servicio (SYSTEM) **no** puede leerlas. Por eso se migran a `service-cred.bin`.

### 3.4 Instalar el servicio

```powershell
.\tools\install-service.ps1 -Build     # ACLs + sc create + start (como admin)
```

### 3.5 Enrutar las apps (IFEO)

```powershell
RunAsAdministrator.exe --apply-ifeo    # registra el shim para cada app de la whitelist
```

A partir de aquí, el Dev ejecuta la app aprobada y **se eleva sola**.

---

## 4. Experiencia del desarrollador (0 interacción)

- No abre nunca la herramienta de TI ni ve UAC.
- Lanza la app como siempre: `erp.exe`, doble clic en el acceso directo, etc.
- IFEO desvía el lanzamiento al shim, que pide la elevación al servicio; el
  servicio valida y lanza la app elevada.
- Alternativa sin IFEO: `RunAsAdministrator.exe --run <appId> [args]` desde el
  terminal (mismo pipeline de validación).
- IFEO solo se registra para imágenes de la whitelist. Una app **nunca listada**
  no se intercepta: sigue el UAC nativo de Windows.
- Si el shim recibe una ruta que no coincide con la política, o los argumentos no
  cuadran con `argsRegex`, el lanzamiento se **deniega** y queda registrado.

Ejemplo (app de negocio aprobada):

```powershell
runasadministrator --run erp --report                       # OK (permitido por argsRegex)
# argumento fuera de la política:
runasadministrator --run erp "--export C:\datos"            # DENEGADO (argsRegex lo bloquea)
```

> Docker y otros intérpretes genéricos **no** se asumen aprobados: si se
> necesitan, requieren análisis de seguridad y una política de argumentos muy
> restrictiva, porque permiten ejecutar binarios arbitrarios como admin.

---

## 5. Validación antes de lanzar (B2)

Orden del pipeline (`Core/PolicyValidator.cs`), el primero que falla deniega:

1. **Firma de la política** (B3, al cargarla). Si no valida, no se eleva nada.
2. **Ruta inmutable** — la ruta final (resolviendo symlinks/junctions) debe quedar
   bajo `%ProgramFiles%`, `%ProgramFiles(x86)%`, `%SystemRoot%` o `System32`.
   Evita sustituir el binario por un enlace a una zona escribible por el usuario.
3. **SHA-256** — el hash real del binario debe coincidir con el de la política.
   Evita sustituir el ejecutable (`docker.exe` por otro).
4. **Argumentos** — `Regex.IsMatch` **full-match** contra `argsRegex`.
   Evita escapes como `docker run -v C:\:...`. `argsRegex` vacío = sin argumentos.
5. **Usuario** — la cuenta del operador (identidad **real**, por impersonación del
   pipe) debe estar en `users[]`.

Cada denegación se etiqueta (`deny_policy`, `deny_path`, `deny_hash`, `deny_args`,
`deny_user`, `deny_not_whitelisted`) y se registra.

---

## 6. Registro de asignaciones y auditoría (B4) + telemetría (B5)

**Asignación** (dentro de la política firmada): por cada app, `grantedBy`
(quién aprobó) y `grantedAt` (desde cuándo), además de `users[]` (para quién).
El historial de cambios es el del repositorio git (`policy` versionada aparte /
en el repositorio de configuración de TI).

**Telemetría** (`audit\telemetry.jsonl`, append-only): cada evento
`elevate_ok`, `deny_*`, `incompatible`, `error_*` con `ts`, `action`, `appId`,
`appName`, `caller`, `argsHash`, `details`. Los argumentos **no** se guardan en
claro; solo su hash abreviado.

**Badge "NO COMPATIBLE" (B5):** si una app falla por incompatibilidad
(p.ej. Win32 740, `ERROR_ELEVATION_REQUIRED`), se marca en
`state\runtime-compat.json` y la UI muestra el badge **NO COMPATIBLE** (sin
re-firmar la política). También se puede fijar manualmente con la casilla en Policy.

**Herramientas:**

- UI: **Policy → Auditoría…** (asignaciones + últimos eventos).
- CLI: `.\tools\audit-report.ps1` → `audit-report-<fecha>.csv` (requiere consola elevada: `audit\telemetry.jsonl` no es legible por usuarios estándar).

```powershell
.\tools\audit-report.ps1                      # todo
.\tools\audit-report.ps1 -OnlyEvents          # solo eventos
.\tools\audit-report.ps1 -OutFile C:\temp\audit.csv
```

Responde a: **"qué apps pueden elevar, para quién, desde cuándo y quién lo otorgó"**
+ historial de eventos.

---

## 7. Nota de seguridad: IFEO y EDR ([REFERENCIA EDR ELIMINADA])

- El enrutamiento por **IFEO "Debugger"** es una técnica de persistencia que los
  EDR ([REFERENCIA EDR ELIMINADA] está desplegado) pueden **monitorizar o bloquear**.
- **Antes de producción:** coordinar con Seguridad; considerar allow-list de la
  ruta/clave en el EDR.
- **Plan B** si el EDR lo bloquea: accesos directos de TI + menú contextual, o el
  modo `--run <appId>` (sin IFEO), que usa el mismo pipeline de validación.
- El shim **nunca** enruta `RunAsAdministrator.exe` (evita bucles) y el servicio
  **puentea** IFEO al lanzar la app real para evitar recursión.

### 7.1. Smart App Control / WDAC: la firma de código es OBLIGATORIA

Durante las pruebas se confirmó, en esta máquina, que **Smart App Control (SAC)**
está **activado y en modo forzado**:

```text
CodeIntegrityPolicyEnforcementStatus : 2   (enforced)
VerifiedAndReputablePolicyState      : 1   (SAC activado)
SecurityServicesRunning              : {2, 3, 4, 7}
VirtualizationBasedSecurityStatus    : 2
```

Síntoma observado: el ejecutable arranca pero **no puede cargar el DLL gestionado**:

```text
System.IO.FileLoadException: Could not load file or assembly 'RunAsAdministrator.dll'.
Una directiva de Control de aplicaciones bloqueó este archivo. (0x800711C7)
```

Evento de Code Integrity:

```text
3077 (Error): Code Integrity determined that a process (...RunAsAdministrator.exe)
attempted to load (...RunAsAdministrator.dll) that did not meet the Enterprise
signing level requirements or violated code integrity policy
(Policy ID:{0283ac0f-fff1-49ae-ada1-8a933130cad6}).
```

**Consecuencias y requisitos de despliegue:**

1. **Firmar el binario es obligatorio**, no opcional. SAC/WDAC bloquean ejecutables
   y DLLs sin firmar o sin reputación (ISG). Sin firma, la herramienta **no
   arranca** en equipos con SAC (Windows 11 por defecto en muchas flotas) o con
   WDAC corporativo.
2. Firma recomendada: **Authenticode con certificado EV / de confianza Microsoft**
   (acumula reputación ISG). Publicar el binario y el DLL firmados.
3. Si la organización usa **WDAC** (políticas `*.cip`), añadir una regla que
   permita el **publisher**/certificado de firma (o la ruta gestionada por TI).
4. SAC y WDAC son independientes del EDR: hay que coordinar **ambos**.
5. Para pruebas locales sin tocar SAC (que solo se puede desactivar reinstalando
   Windows): usar una VM de laboratorio **sin SAC** y con el EDR en modo auditoría
   o con exclusiones, o firmar el binario de desarrollo.

---

## 8. Primitivo de elevación (limitación conocida)

La elevación usa las **credenciales configuradas** (`service-cred.bin`) vía
`ProcessStartInfo` (Domain/UserName/Password), igual que el proyecto original.
El **endurecimiento** de este primitivo (elevar el token a alta integridad de
forma explícita, p.ej. `CreateProcessWithTokenW`/token de aceptación) queda como
tarea separada; aquí se conserva el comportamiento heredado para no alterar la
semántica existente. Documentar y validar con Seguridad si se requiere
elevación de alta integridad garantizada.

---

## 9. Referencia rápida de comandos

```powershell
# Estado general (TI, admin)
RunAsAdministrator.exe --status

# ACLs de almacenes locales (TI, admin)
RunAsAdministrator.exe --configure-security

# Ciclo de política (TI, admin)
RunAsAdministrator.exe                 # UI: Policy / Audit
.\tools\gen-keypair.ps1 -Build         # llaves (una vez)
.\tools\sign-policy.ps1                # firmar
.\tools\sign-policy.ps1 -Verify        # verificar

# Servicio + enrutamiento (admin)
.\tools\install-service.ps1 -Build
RunAsAdministrator.exe --apply-ifeo
RunAsAdministrator.exe --remove-ifeo
.\tools\install-service.ps1 -Uninstall -RemoveIfeo

# Dev (sin admin, sin UI)
RunAsAdministrator.exe --run <appId> [args]

# Auditoría (TI)
.\tools\audit-report.ps1
```
