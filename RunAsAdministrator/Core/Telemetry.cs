using System;
using System.IO;
using System.Text.Json;

namespace RunAsAdministrator.Core
{
    /// <summary>
    /// Telemetría (B5): cada evento de elevación/denegación/incompatibilidad se
    /// registra en el log Serilog (visible en LogViewer) y en un archivo
    /// append-only telemetry.jsonl para el reporte de auditoría (B4).
    /// </summary>
    public static class Telemetry
    {
        private static readonly object FileLock = new object();

        public static void Record(string action, string appId, string appName, string caller, string args, string details)
        {
            string ts = DateTime.UtcNow.ToString("o");
            string safeArgs = (args ?? string.Empty);
            string argsHash = ShortSha256(safeArgs);

            // 1) Log estructurado (Serilog -> LiteDB, visible en LogViewer).
            // Nunca se escriben argumentos en claro: pueden contener secretos.
            GlobalVars.Loggi.Information(
                "Telemetry {Action}: app={AppId} ({AppName}) caller={Caller} argsHash={ArgsHash} details={Details}",
                action, appId, appName, caller, argsHash, details);

            // 2) telemetry.jsonl append-only
            try
            {
                var entry = new
                {
                    ts,
                    action,
                    appId,
                    appName,
                    caller,
                    argsHash,
                    details
                };
                string line = JsonSerializer.Serialize(entry);
                lock (FileLock)
                {
                    ProtectedPaths.EnsureAuditDirectory();
                    // Cerrar una ACL heredada antes de anexar (evita manipulación previa).
                    ProtectedPaths.HardenFile(GlobalVars.TelemetryPath, allowUsersRead: false);
                    File.AppendAllText(GlobalVars.TelemetryPath, line + Environment.NewLine);
                    ProtectedPaths.HardenFile(GlobalVars.TelemetryPath, allowUsersRead: false);
                }
            }
            catch (Exception ex)
            {
                GlobalVars.Loggi.Warning(ex, "No se pudo escribir telemetry.jsonl: {Message}", ex.Message);
            }
        }

        /// <summary>Marca runtime (sin re-firmar la política) para el badge "NO COMPATIBLE" (B5).</summary>
        public static void MarkIncompatible(string appId, string appName, string reason)
        {
            RuntimeCompat.Set(appId, true, reason);
            Record("incompatible", appId, appName, string.Empty, string.Empty, reason);
        }

        private static string ShortSha256(string text)
        {
            try
            {
                using (var sha = System.Security.Cryptography.SHA256.Create())
                {
                    byte[] h = sha.ComputeHash(System.Text.Encoding.UTF8.GetBytes(text ?? string.Empty));
                    return BitConverter.ToString(h).Replace("-", string.Empty).Substring(0, 16).ToLowerInvariant();
                }
            }
            catch
            {
                return string.Empty;
            }
        }
    }
}
