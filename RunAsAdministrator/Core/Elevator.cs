using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Security;
using System.Threading.Tasks;

namespace RunAsAdministrator.Core
{
    /// <summary>
    /// Lógica central de elevación compartida por el servicio y el modo manual.
    /// Carga la política (verificando firma - B3), valida la app (B2) y la lanza
    /// con las credenciales de elevación. Emite telemetría (B5) en cada resultado.
    /// </summary>
    public static class Elevator
    {
        /// <summary>
        /// Eleva una app por su appId. Devuelve true si se lanzó.
        /// caller = cuenta del operador (DOMAIN\user) que dispara.
        /// </summary>
        public static bool TryElevateById(string appId, string args, string caller, out string reason)
        {
            reason = string.Empty;

            // 1. Cargar política verificando firma (B3)
            if (!PolicyStore.TryLoadVerified(out PolicyDocument doc, out string polReason))
            {
                reason = "Política inválida: " + polReason;
                Telemetry.Record("deny_policy", appId, string.Empty, caller, args, polReason);
                return false;
            }

            PolicyApp app = doc.Apps.Find(a => string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase));
            if (app == null)
            {
                reason = "App no está en la whitelist: " + appId;
                Telemetry.Record("deny_not_whitelisted", appId, string.Empty, caller, args, "appId no encontrado en política");
                return false;
            }

            return ElevateApp(app, args, caller, out reason);
        }

        /// <summary>Valida (B2) y lanza una app ya resolvida de la política.</summary>
        public static bool ElevateApp(PolicyApp app, string args, string caller, out string reason)
        {
            reason = string.Empty;

            // Badge runtime NO COMPATIBLE (B5) - no autoriza, solo avisa pero bloquea el lanzamiento
            if (RuntimeCompat.IsIncompatible(app.Id))
            {
                reason = "App marcada como NO COMPATIBLE (runtime): " + RuntimeCompat.GetReason(app.Id);
                Telemetry.Record("deny_incompatible", app.Id, app.Name, caller, args, reason);
                return false;
            }

            // 2. Validación B2 (ruta, hash, args, usuario)
            ValidationResult vr = PolicyValidator.Validate(app, args, caller);
            if (!vr.Allowed)
            {
                Telemetry.Record(vr.TelemetryAction, app.Id, app.Name, caller, args, vr.Reason);
                reason = vr.Reason;
                return false;
            }

            // 3. Cargar credenciales de elevación (DPAPI LocalMachine)
            if (!ServiceCredentials.TryLoad(out string dom, out string user, out SecureString pw, out string credReason))
            {
                reason = credReason;
                Telemetry.Record("error_creds", app.Id, app.Name, caller, args, credReason);
                return false;
            }

            try
            {
                var template = new ProcessStartInfo
                {
                    Domain = dom,
                    UserName = user,
                    Password = pw,
                    LoadUserProfile = true
                };

                GlobalVars.Loggi.Information("Elevando {App} ({Path}) como {Domain}\\{User} para {Caller}", app.Name, app.Path, dom, user, caller);

                // Lanzar puenteando IFEO para evitar recursión (ver IfeoHelper).
                Process p = IfeoHelper.LaunchBypassingIfeo(app.Path, args ?? string.Empty, template, out string launchError);
                if (p != null)
                {
                    Telemetry.Record("elevate_ok", app.Id, app.Name, caller, args, "proceso iniciado PID " + p.Id);
                    reason = "OK";
                    p.Dispose();
                    return true;
                }

                reason = string.IsNullOrEmpty(launchError) ? "No se pudo iniciar el proceso" : launchError;
                Telemetry.Record("error_start", app.Id, app.Name, caller, args, reason);
                return false;
            }
            catch (Win32Exception win32)
            {
                // B5: código 740 = ERROR_ELEVATION_REQUIRED / fallo de compatibilidad frecuente
                reason = "Win32 " + win32.NativeErrorCode + ": " + win32.Message;
                if (win32.NativeErrorCode == 740 || win32.NativeErrorCode == 2)
                {
                    Telemetry.MarkIncompatible(app.Id, app.Name, reason);
                }
                else
                {
                    Telemetry.Record("error_start", app.Id, app.Name, caller, args, reason);
                }
                return false;
            }
            catch (Exception ex)
            {
                reason = ex.Message;
                Telemetry.Record("error_start", app.Id, app.Name, caller, args, ex.Message);
                return false;
            }
        }
    }
}
