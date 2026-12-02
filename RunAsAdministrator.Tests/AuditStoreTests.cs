using System;
using System.IO;
using System.Text.Json;
using Xunit;
using RunAsAdministrator.Core;

namespace RunAsAdministrator.Tests
{
    public class AuditStoreTests
    {
        private static string CreateTempAuditFile()
        {
            string dir = Path.Combine(Path.GetTempPath(), "RunAsAdministrator.Tests", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            return Path.Combine(dir, "telemetry.jsonl");
        }

        private static string Line(DateTime ts, string action, string appId, string caller, string details)
        {
            return JsonSerializer.Serialize(new
            {
                ts = ts.ToString("o"),
                action,
                appId,
                appName = "Test App",
                caller,
                argsHash = "0123456789abcdef",
                details
            });
        }

        [Fact]
        public void Compact_Elimina_Eventos_Mayores_A_Noventa_Dias()
        {
            string path = CreateTempAuditFile();
            try
            {
                File.WriteAllLines(path, new[]
                {
                    Line(DateTime.UtcNow.AddDays(-91), "deny_user", "old", "S-1-5-21-1", "antiguo"),
                    Line(DateTime.UtcNow.AddDays(-10), "elevate_ok", "new", "S-1-5-21-1", "reciente")
                });

                AuditStore.Compact(path, harden: false);

                string[] lines = File.ReadAllLines(path);
                Assert.Single(lines);
                Assert.Contains("\"new\"", lines[0], StringComparison.Ordinal);
                Assert.DoesNotContain("\"old\"", lines[0], StringComparison.Ordinal);
            }
            finally
            {
                TryDelete(Path.GetDirectoryName(path));
            }
        }

        [Fact]
        public void ReadPage_Mapea_Sid_Y_No_Expone_Args()
        {
            string path = CreateTempAuditFile();
            try
            {
                File.WriteAllText(path, Line(DateTime.UtcNow, "deny_args", "app-1", "S-1-5-21-1", "argumentos rechazados") + Environment.NewLine);

                var page = AuditStore.ReadPage(path, 0, 10);

                Assert.Single(page.Items);
                Assert.Equal("S-1-5-21-1", page.Items[0].CallerSid);
                Assert.Equal(string.Empty, page.Items[0].CallerAccount);
                Assert.DoesNotContain("args", page.Items[0].Details, StringComparison.OrdinalIgnoreCase);
            }
            finally
            {
                TryDelete(Path.GetDirectoryName(path));
            }
        }

        [Fact]
        public void ExportCsv_Escapa_Comas_Y_Comillas()
        {
            string path = CreateTempAuditFile();
            try
            {
                File.WriteAllText(path, Line(DateTime.UtcNow, "deny", "app,1", "DOM\\user", "detalle con \"comillas\"") + Environment.NewLine);

                string csv = AuditStore.ExportCsv(path);

                Assert.Contains("timestamp,action,appId,appName,callerSid,callerAccount,details", csv, StringComparison.Ordinal);
                Assert.Contains("\"app,1\"", csv, StringComparison.Ordinal);
                Assert.Contains("\"detalle con \"\"comillas\"\"\"", csv, StringComparison.Ordinal);
            }
            finally
            {
                TryDelete(Path.GetDirectoryName(path));
            }
        }

        [Fact]
        public void GetAlerts_Cuenta_Denegaciones_Y_Errores()
        {
            string path = CreateTempAuditFile();
            try
            {
                File.WriteAllLines(path, new[]
                {
                    Line(DateTime.UtcNow, "deny_user", "a", "S-1-5-21-1", ""),
                    Line(DateTime.UtcNow, "deny_hash", "b", "S-1-5-21-1", ""),
                    Line(DateTime.UtcNow, "error_start", "c", "S-1-5-21-1", "")
                });

                var alerts = AuditStore.GetAlerts(path);

                Assert.Contains(alerts, a => a.Code == "denied" && a.Count == 2);
                Assert.Contains(alerts, a => a.Code == "errors" && a.Count == 1);
            }
            finally
            {
                TryDelete(Path.GetDirectoryName(path));
            }
        }

        private static void TryDelete(string directory)
        {
            try
            {
                if (!string.IsNullOrWhiteSpace(directory) && Directory.Exists(directory))
                {
                    Directory.Delete(directory, recursive: true);
                }
            }
            catch { }
        }
    }
}
