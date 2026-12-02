using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using RunAsAdministrator.Contracts;

namespace RunAsAdministrator.Core
{
    /// <summary>
    /// Almacén local de auditoría sobre telemetry.jsonl. No envía datos a ningún
    /// servicio externo. Aplica retención de 90 días y exportación CSV.
    /// </summary>
    public static class AuditStore
    {
        public const int RetentionDays = 90;
        private static readonly object Sync = new object();
        private static Timer _retentionTimer;

        /// <summary>
        /// Aplica retención al archivo por defecto.
        /// </summary>
        public static void Compact()
        {
            Compact(AppPaths.TelemetryPath);
        }

        /// <summary>
        /// Aplica retención al archivo indicado. Es idempotente.
        /// </summary>
        public static void Compact(string path, bool harden = true)
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            {
                return;
            }

            lock (Sync)
            {
                try
                {
                    DateTime cutoff = DateTime.UtcNow.AddDays(-RetentionDays);
                    var kept = new List<string>();
                    foreach (string line in File.ReadLines(path))
                    {
                        if (string.IsNullOrWhiteSpace(line))
                        {
                            continue;
                        }

                        if (!TryGetTimestamp(line, out DateTime ts) || ts >= cutoff)
                        {
                            kept.Add(line);
                        }
                    }

                    string temp = path + ".tmp";
                    File.WriteAllLines(temp, kept, new UTF8Encoding(false));
                    File.Move(temp, path, overwrite: true);
                    if (harden)
                    {
                        ProtectedPaths.HardenFile(path, allowUsersRead: false);
                    }
                }
                catch (Exception ex)
                {
                    AppLog.Logger.Warning(ex, "No se pudo aplicar retención de auditoría: {Message}", ex.Message);
                }
            }
        }

        /// <summary>
        /// Lee una página de auditoría. No devuelve argumentos ni secretos.
        /// </summary>
        public static AuditPage ReadPage(int offset, int limit)
        {
            return ReadPage(AppPaths.TelemetryPath, offset, limit);
        }

        public static AuditPage ReadPage(string path, int offset, int limit)
        {
            if (offset < 0) offset = 0;
            if (limit <= 0) limit = 100;
            if (limit > 1000) limit = 1000;

            var all = new List<AuditItem>();
            if (File.Exists(path))
            {
                try
                {
                    foreach (string line in File.ReadLines(path))
                    {
                        var item = ParseItem(line);
                        if (item != null) all.Add(item);
                    }
                }
                catch (Exception ex)
                {
                    AppLog.Logger.Warning(ex, "No se pudo leer auditoría: {Message}", ex.Message);
                }
            }

            var page = all.Skip(offset).Take(limit).ToList();
            return new AuditPage
            {
                Items = page,
                Offset = offset,
                Limit = limit,
                Total = all.Count,
                HasMore = offset + page.Count < all.Count
            };
        }

        /// <summary>
        /// Exporta la auditoría a CSV en memoria. El llamador decide dónde guardarla.
        /// </summary>
        public static string ExportCsv()
        {
            return ExportCsv(AppPaths.TelemetryPath);
        }

        public static string ExportCsv(string path)
        {
            var sb = new StringBuilder();
            sb.AppendLine("timestamp,action,appId,appName,callerSid,callerAccount,details");
            if (File.Exists(path))
            {
                foreach (string line in File.ReadLines(path))
                {
                    var item = ParseItem(line);
                    if (item == null) continue;
                    sb.AppendLine(string.Join(",",
                        Csv(item.Timestamp),
                        Csv(item.Action),
                        Csv(item.AppId),
                        Csv(item.AppName),
                        Csv(item.CallerSid),
                        Csv(item.CallerAccount),
                        Csv(item.Details)));
                }
            }
            return sb.ToString();
        }

        /// <summary>
        /// Alertas locales simples: denegaciones y errores recientes.
        /// </summary>
        public static List<AuditAlert> GetAlerts()
        {
            return GetAlerts(AppPaths.TelemetryPath);
        }

        public static List<AuditAlert> GetAlerts(string path)
        {
            var page = ReadPage(path, 0, 1000);
            var result = new List<AuditAlert>();
            int denied = page.Items.Count(i => i.Action.StartsWith("deny_", StringComparison.OrdinalIgnoreCase));
            int errors = page.Items.Count(i => i.Action.StartsWith("error_", StringComparison.OrdinalIgnoreCase));
            if (denied > 0)
            {
                result.Add(new AuditAlert { Code = "denied", Message = "Intentos denegados recientes", Count = denied });
            }
            if (errors > 0)
            {
                result.Add(new AuditAlert { Code = "errors", Message = "Errores recientes", Count = errors });
            }
            return result;
        }

        public static void StartRetentionTimer()
        {
            lock (Sync)
            {
                if (_retentionTimer != null) return;
                _retentionTimer = new Timer(_ =>
                {
                    try { Compact(); }
                    catch { /* la auditoría nunca debe tumbar el servicio */ }
                }, null, TimeSpan.Zero, TimeSpan.FromHours(24));
            }
        }

        public static void StopRetentionTimer()
        {
            lock (Sync)
            {
                _retentionTimer?.Dispose();
                _retentionTimer = null;
            }
        }

        private static AuditItem ParseItem(string line)
        {
            if (string.IsNullOrWhiteSpace(line)) return null;
            try
            {
                using (var doc = JsonDocument.Parse(line))
                {
                    var root = doc.RootElement;
                    string caller = GetString(root, "caller");
                    bool isSid = caller.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase);
                    return new AuditItem
                    {
                        Timestamp = GetString(root, "ts"),
                        Action = GetString(root, "action"),
                        AppId = GetString(root, "appId"),
                        AppName = GetString(root, "appName"),
                        CallerSid = isSid ? caller : string.Empty,
                        CallerAccount = isSid ? string.Empty : caller,
                        Details = GetString(root, "details")
                    };
                }
            }
            catch
            {
                return null;
            }
        }

        private static bool TryGetTimestamp(string line, out DateTime ts)
        {
            ts = DateTime.MinValue;
            try
            {
                using (var doc = JsonDocument.Parse(line))
                {
                    string value = GetString(doc.RootElement, "ts");
                    return DateTime.TryParse(value, CultureInfo.InvariantCulture,
                        DateTimeStyles.RoundtripKind, out ts);
                }
            }
            catch
            {
                return false;
            }
        }

        private static string GetString(JsonElement root, string property)
        {
            return root.TryGetProperty(property, out JsonElement value) && value.ValueKind == JsonValueKind.String
                ? value.GetString() ?? string.Empty
                : string.Empty;
        }

        private static string Csv(string value)
        {
            string v = value ?? string.Empty;
            if (v.IndexOfAny(new[] { ',', '"', '\r', '\n' }) >= 0)
            {
                return "\"" + v.Replace("\"", "\"\"") + "\"";
            }
            return v;
        }
    }
}
