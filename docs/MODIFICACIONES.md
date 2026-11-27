# MODIFICACIONES

Modificaciones realizadas al fork de **RunAsAdmin** (upstream: [HendrikKoelbel/RunAsAdmin](https://github.com/HendrikKoelbel/RunAsAdmin)) por el que ahora se distribuye como **RunAsAdministrator**.

## Resumen ejecutivo

Este fork endurece la seguridad del proyecto original:

1. Elimina código heredado inseguro (claves de cifrado hardcodeadas, auto-update hacia repositorios de terceros, borrado de la Marca de la Web, elevación arbitraria y consultas forest-wide de usuarios de Active Directory).
2. Elimina código muerto y dependencias que ya no se utilizan, reduciendo la superficie de ataque y el tamaño del ejecutable.
3. Renombra la aplicación a **RunAsAdministrator** y sube la versión a **3.0.0**.

Todas las eliminaciones son de código que **no se utilizaba** o que **suponía un riesgo de seguridad/suministro**.

---

## A1. Eliminación de criptografía heredada con claves hardcodeadas

**Qué se hizo**
- Se eliminaron los métodos `DecryptLegacy` y `MigrateLegacyEncryption` de `Core/SecurityHelper.cs`.
- Estos métodos contenían una clave y un vector de inicialización (IV) en texto plano en el código fuente:
  - `_key = "Lf7Xw5g8GFczu$^&6bJfhfjXa6"`
  - `_iv = "T4-+6t*C=-c7uP$2h?S^&PG"`

**Por qué**
- Una clave de cifrado en el código fuente es pública: cualquier persona con acceso al binario puede descifrar los datos "protegidos".
- El método estaba marcado `[Obsolete]` pero seguía compilado e invocable, por lo que constituía una puerta trasera latente.

**Ventaja / Impacto**
- Se eliminan ~60 líneas de código y la superficie de ataque asociada.
- El cifrado actual (DPAPI con `ProtectedData.Protect/Unprotect`) es el único mecanismo de encriptación de credenciales.
- **Compatibilidad:** la entropy DPAPI (`RunAsAdmin_Security_v2.0`) se conserva para que las contraseñas ya guardadas en `Settings.json` sigan siendo descifrables tras el rename.

---

## A2. Eliminación de Onova y del auto-update hacia un repositorio de terceros

**Qué se hizo**
- Se eliminó el flujo completo de auto-update:
  - Loop de comprobación cada 5 minutos (`InitializeUpdater`).
  - Botón "Update" y su gestión (`UpdateButton_Click`).
  - `UpdateBadge` de la interfaz.
  - Ventana `UpdateWindow` (`.xaml` y `.xaml.cs`).
  - Propiedades de configuración `GitHubUsername`, `GitHubProjectName`, `GitHubAssetName` en `GlobalVars.cs`.
  - Paquete NuGet **Onova**.

**Por qué**
- La aplicación consultaba `github.com/HendrikKoelbel/RunAsAdmin` (repositorio de un tercero) cada 5 minutos y podía descargar y ejecutar código del mismo (cadena de suministro).
- En un fork controlado por TI esto es un vector de ataque: si el repositorio upstream se compromete, el compromiso se propaga a todos los clientes que se auto-actualizan.
- La empresa distribuye las actualizaciones a través de su instalador de TI.

**Ventaja / Impacto**
- El binario ya no contacta con repositorios externos en tiempo de ejecución.
- Eliminación de ~140 líneas de código y del paquete Onova.
- Las actualizaciones pasan por el proceso oficial de TI (mayor control y auditabilidad).

---

## A3. Eliminación del borrado de Zone.Identifier (Mark-of-the-Web)

**Qué se hizo**
- Se eliminó el bloque que eliminaba el flujo de datos alternativo (ADS) `Zone.Identifier` de cualquier `.exe` antes de lanzarlo (`file.DeleteAlternateDataStream("Zone.Identifier")`).
- Se eliminó el paquete NuGet **Trinet.Core.IO.Ntfs** (único uso era este).

**Por qué**
- `Zone.Identifier` es la "Marca de la Web" (Mark-of-the-Web, MOTW). Windows y SmartScreen la usan para bloquear/avisar de archivos descargados de Internet (capa de protección).
- Eliminarla desactiva esa protección para el archivo, una anti-protección introducida como "feature" en el código original.

**Ventaja / Impacto**
- La protección de Windows/SmartScreen se mantiene intacta para los archivos lanzados.
- Reducción de código y de una dependencia NuGet.

---

## A4. Eliminación del botón "Restart as Admin" (elevación arbitraria)

**Qué se hizo**
- Se eliminó el botón "Restart as Admin" y su handler `RestartWithAdminRightsButton_Click`.
- Se eliminaron las ayudas asociadas: `Core/DirectoryHelper.cs`, `Core/FileHelper.cs` (código muerto) y el paquete NuGet **SimpleImpersonation**.

**Por qué**
- El botón reiniciaba la propia herramienta con las credenciales guardadas. Si funcionaba desde un usuario estándar, era un **elevador arbitrario**: levantaba la herramienta con privilegios elevados y, desde ahí (el botón principal se habilita si `IsAdministrator`), permitía ejecutar cualquier `.exe`.
- Toda elevación debe pasar por el control de la aplicación y, en el escenario de este fork, por el despliegue controlado por TI.

**Ventaja / Impacto**
- Ya no existe una ruta de elevación automática de la propia herramienta.
- La regla existente se mantiene: si la aplicación no se ejecuta como administrador, el botón de lanzar programas queda deshabilitado (`MainWindow.xaml.cs`).
- La única acción permitida es lanzar `.exe` con credenciales desde la aplicación ya ejecutada con privilegios elevados.

---

## A5. Eliminación de la consulta forest-wide de usuarios de Active Directory

**Qué se hizo**
- `Core/Helper.GetAllUsers()` fue reescrito: ahora combina únicamente:
  - Usuarios locales de la máquina (`GetLocalUsers`, vía `WinNT://máquina`).
  - Usuarios de Active Directory con **perfil local** en la máquina (`GetCachedADUsers`, vía registros de perfil en `ProfileList`).
- Se eliminó `GetADUsers()` (que usaba `PrincipalSearcher` sobre **todo el bosque AD**).
- Se eliminó la clase duplicada `Core/UserListHelper.cs` (código muerto).

**Por qué**
- El código original enumeraba **todos** los usuarios de todos los dominios del bosque Active Directory en cada arranque:
  - **Rendimiento:** búsquedas lentas y con dependencia de disponibilidad del controlador de dominio.
  - **Privacidad/seguridad:** exponía un inventario completo de cuentas del dominio en el combo de usuario de la interfaz.
- Solo interesan los usuarios que realmente usan esa máquina.

**Ventaja / Impacto**
- Arranque sin consultas al controlador de dominio (sin red, sin latencia).
- No se expone el inventario del dominio.
- Se conserva el descubrimiento automático de usuarios de dominio con perfil local aunque el AD no esté accesible.

---

## Limpieza adicional de código muerto y dependencias

Como resultado colateral de los cambios anteriores quedaron sin uso las siguientes clases y paquetes, y se eliminaron:

| Elemento | Tipo | Motivo |
|---|---|---|
| `Core/DirectoryHelper.cs` | Clase | Solo la usaba "Restart as Admin" (A4) |
| `Core/FileHelper.cs` | Clase | Código muerto, nunca referenciado |
| `Core/UserListHelper.cs` | Clase | Duplicado de `Helper`, nunca referenciado |
| `Core/DomainHelper.cs` | Clase | Código muerto, nunca referenciado |
| `Core/WM.cs` | Clase | Código muerto, nunca referenciado |
| `Views/UpdateWindow` | Vistas | Usadas solo por el auto-update (A2) |
| **Onova** | Paquete NuGet | Auto-update (A2) |
| **Trinet.Core.IO.Ntfs** | Paquete NuGet | Borrado de MOTW (A3) |
| **SimpleImpersonation** | Paquete NuGet | "Restart as Admin" (A4) |
| **MahApps.Metro.IconPacks** | Paquete NuGet | Solo lo usaba el badge de Update (A2) |

**Resultado total:** ~1000 líneas de código eliminadas y 4 dependencias NuGet menos.

---

## Renombre a RunAsAdministrator y versión 3.0.0

- Solución, proyecto, ensamblado y ejecutable renombrados de `RunAsAdmin` a `RunAsAdministrator`.
- Namespaces C# (`RunAsAdmin.*` → `RunAsAdministrator.*`), `x:Class`/`xmlns` XAML y título de la ventana actualizados.
- `AssemblyTitle`, `AssemblyProduct`, `Product`, `StartupObject` y `AssemblyName` actualizados.
- `AssemblyVersion` / `AssemblyFileVersion` subidos de **2.1.4** a **3.0.0**.
- CI (`ci.yml`) y release (`release.yml`) actualizados con las nuevas rutas y nombres de artefacto (`RunAsAdministrator.exe` / `RunAsAdministrator.zip`).
- README actualizado con el nuevo nombre, enlaces al fork y referencias a este documento.

**Impacto operativo (migración):**
- La carpeta de datos pasa a `%ProgramData%\RunAsAdministrator`. Los logs/settings antiguos de `C:\Users\Public\Documents\RunAsAdministrator` y del fork `RunAsAdmin` se migran de forma best-effort y/o se cierran a `Users`; la contraseña puede requerir re-introducirse una vez.
- La entropy DPAPI se conserva, pero como los datos viven en la carpeta nueva, el usuario re-ingresará sus credenciales una única vez al actualizar.

---

## B1–B5. Whitelist firmada con elevación transparente y auditada

Se añade un sistema de **whitelist firmada** que permite a los desarrolladores
ejecutar apps aprobadas con privilegios elevados **sin interacción**, mientras
que solo TI puede aprobar/quitar y auditar. El detalle operativo completo está en
[`docs/WORKFLOW-ELEVACION.md`](WORKFLOW-ELEVACION.md).

| Feature | Descripción | Dónde |
|---|---|---|
| **B1** | Whitelist (mín. 5 apps) que reemplaza al `OpenFileDialog` multiselección. Cada entrada: `path`, `sha256`, `argsRegex`, `users[]`, `compatFlag`. La UI lista las apps aprobadas. | `Core/PolicyDocument.cs`, `Views/PolicyWindow.xaml(.cs)` |
| **B2** | Validación antes de lanzar: firma → ruta en ubicación de sistema → `SHA256` → `argsRegex` full-match → `users[]`. Bloquea sustitución de exe y escape de argumentos. **T2 pendiente:** cerrar `%SystemRoot%\Temp` y añadir Authenticode/writability. | `Core/PolicyValidator.cs` |
| **B3** | Firma criptográfica asimétrica (RSA-3072 + SHA-256 PSS) sobre la forma canónica de la política. Clave **pública embebida**; la privada protegida con DPAPI. Aunque alguien escriba `policy.json`, el launcher lo rechaza. | `Core/PolicySigner.cs`, `Core/PolicyStore.cs`, `Core/PolicyPublicKey.cs` |
| **B4** | Registro de asignación: `grantedBy` + `grantedAt` dentro de la política, historial en git y reporte (`tools/audit-report.ps1` → CSV). Responde "qué apps pueden elevar, para quién, desde cuándo". | `Core/PolicyDocument.cs`, `Views/AuditWindow.xaml(.cs)` |
| **B5** | Flag/badge **NO COMPATIBLE** + evento de telemetría cuando una app falla por incompatibilidad (p.ej. Win32 740). Se persiste en `state\runtime-compat.json` (sin re-firmar la política), la telemetría en `audit\telemetry.jsonl` y se muestra en la UI. | `Core/RuntimeCompat.cs`, `Core/Telemetry.cs` |

**Arquitectura (un solo binario, varios modos):**
- `--service`: servicio de Windows (SYSTEM) que escucha un **named pipe** y eleva.
- `--shim <exe> [args]`: invocado **transparentemente** por **IFEO**.
- `--run <appId> [args]`: cliente CLI del desarrollador (sin UI, sin admin).
- *(sin args)*: UI WPF de TI (Policy / Audit), protegida por UAC.

**Seguridad y notas**
- La **identidad del operador** se obtiene por **impersonación del named pipe** en el
  servicio (nunca se confía en el usuario enviado por el cliente).
- El servicio **puentea IFEO** (quita/restaura `Debugger` bajo mutex) al lanzar la
  app real, para **evitar recursión**.
- **IFEO "Debugger" es una técnica de persistencia monitoreada por EDR**
  ([REFERENCIA EDR ELIMINADA] está desplegado). **Coordinar con Seguridad antes de producción.**
  Plan B: accesos directos de TI / modo `--run`.
- El **primitivo de elevación** (credenciales vía `ProcessStartInfo`) se conserva
  como en el proyecto original; su endurecimiento queda como tarea separada.
- Se mantiene la entropy DPAPI `"RunAsAdmin_Security_v2.0"` para compatibilidad
  con las credenciales ya guardadas.
- Las credenciales de elevación del servicio se guardan con DPAPI
  **LocalMachine** (`config/service-cred.bin`) porque SYSTEM debe poder leerlas.
- **Firma de código OBLIGATORIA:** se confirmó en pruebas que **Smart App Control
  (SAC)**/WDAC bloquean binarios sin firmar (el `.exe` arranca pero no puede cargar
  el `.dll`: `0x800711C7`). Para desplegar hay que **firmar** el binario (Authenticode
  EV/reputación) y, si aplica, añadir reglas de WDAC y coordinación con el EDR.

### T1 — Frontera administrativa y almacenes locales (en curso)

- La UI sin argumentos se relanza con **UAC nativo**; los modos administrativos
  (`--install-service`, `--uninstall-service`, `--configure-security`,
  `--gen-keypair`, `--sign-policy`, `--apply-ifeo`, `--remove-ifeo`, `--status`,
  `--check`, `--pipe-foreground`) fallan con exit 1 si el token no está elevado.
- `--configure-security` e `install-service.ps1` aplican DACLs explícitas y
  **deshabilitan la herencia**: `config`, `logs`, `audit` y `state` quedan en
  **SYSTEM/Administradores**; `policy.json` queda legible por `Users` mientras el
  shim lo necesite.
- El **propietario** de cada objeto endurecido pasa a la cuenta elevada actual
  (TI o SYSTEM), para que un usuario estándar que hubiera creado el archivo no
  pueda recuperar el control reescribiendo la DACL.
- `service-cred.bin`, `policy_private.key`, la telemetría y el estado de IFEO se
  endurecen **antes y después** de escribirse; los logs/settings legacy de Public
  Documents (`RunAsAdministrator` y el fork `RunAsAdmin`) se migran o se cierran.
- La telemetría ya no registra argumentos en claro: solo un hash abreviado.
- Un cliente estándar no crea carpetas ni logs técnicos: si no hay token
  admin/SYSTEM, Serilog devuelve un logger sin sink.
- Verificación: `tools\test-security-baseline.ps1` (requiere consola elevada).